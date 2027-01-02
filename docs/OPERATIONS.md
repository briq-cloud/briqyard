# Operating a briqyard host

What an operator needs: how to install a host, what the configuration means, where things
live, how to upgrade, what to watch, and what to do when something is off.

## Warm catalog

Warm pools are disabled by default. Configure qualified immutable templates and explicit
host ceilings before requesting slots. The type is an operator label; the size must match
the template recipe exactly. A different size needs its own compatible template.

```yaml
templates:
  enabled: true
  warm_pools: true
  service_ready: false   # default; true adds the service-ready-v1 profile (ADR 0127)
  init_ready_init_sha256: "<qualified-init-sha256>"
  warm_policy:
    budget: {memory_mb: 8192, cpu_millis: 4000, root_disk_gb: 64}
    headroom: {memory_mb: 4096, cpu_millis: 2000, disk_free_gb: 32}
    min_mem_available_mb: 4096
    max_fills: 1
    catalog:
      - id: shell-small
        namespace: team
        type: shell
        source_machine: m_source
        snapshot: s_qualified
        generation: g_qualified
        size: {memory_mb: 1024, vcpus: 1, cpu_millis: 1000}
        max_ready: 4
```

Apply YAML through the usual validated daemon handover. Bootstrap preserves operator
configuration. Invalid configuration prevents handover; an API request cannot raise
budgets or catalog ceilings. Budget plus RAM/CPU headroom must fit resolved host capacity.
The optional `budget.data_disk_gb` defaults to zero and limits full data-volume capacity
separately from roots. It must be positive when `unbound_warm_pools` is enabled. Admission
subtracts both logical root and data reservations from sampled pool free space before
enforcing the disk floor; neither receives a sharing discount.
A usable sample retains each slot's disk liability through a claim until a fresh measurement,
so claiming cannot erase allocation that the sample predates.
Configured `init-ready-v1` slots have no data volumes and retain zero data charges.

```sh
briqyard warm-pool catalog team
briqyard warm-pool desired team shell-small --desired 2
```

The corresponding API is `GET /v1/namespaces/team/warm-catalog` and
`PUT /v1/namespaces/team/warm-catalog/shell-small` with `{"desired":2}`. Read the catalog
for configured ceilings, pool desired/creating/ready/claimed counts, aggregate full charges,
measurement age, draining count and blocked reasons. Desired is an upper target.

Creating, paused and failed-but-unreleased slots reserve full recipe RAM, CPU millis and
logical root disk. Copy-on-write sharing does not reduce these charges. Refill requires a
fresh `MemAvailable` and pool-space sample, preserves absolute and percentage disk floors,
and respects namespace quotas and aggregate concurrent-fill/entry limits.

Headroom applies when warm slots are admitted. Ordinary workloads may consume it later:
refill then stops and unused slots drain, while claimed and ordinary guests continue.
Continuous free headroom is not guaranteed when ordinary workloads alone consume it.
Lowered limits and removed entries also drain unused slots through normal cleanup. Charges
remain until cleanup completes. Catalog entries never enable cross-namespace reuse.

## Pristine sandbox seeds

See [Sandbox seeds](SANDBOX-SEEDS.md) for the default-off operator profile and retry contract.

## Install

A Linux server with KVM (`/dev/kvm`), Ubuntu 26.04 (every suite runs there; 24.04 is untested).
Through a fleet, `briqyard host add` runs the script for you (below, and "First OVH host"). By hand, as root:

```bash
curl -fsSLO https://raw.githubusercontent.com/briq-cloud/briqyard/main/hack/bootstrap-host.sh
BRIQYARD_RELEASE=https://github.com/briq-cloud/briqyard/releases/download/v0.1.8 \
BRIQYARD_POOL_DEVICE=/dev/nvme0n1,/dev/nvme1n1 \
BRIQYARD_TOKEN=$(openssl rand -hex 24) \
PRIVATE_ADDRESS=10.42.0.11/16 ALLOWED_CLIENTS=10.42.0.0/16 \
bash bootstrap-host.sh
```

It installs the packages (ZFS, nftables, conntrack-tools, e2fsprogs, gdisk) and checks for `choom` (util-linux, ADR 0111), caps the ZFS cache, loads KVM with `nested` off from the next boot (ADR 0087, on for a host that serves the `nested` class, ADR 0088; `briqyard doctor` warns while it is on, the daemon logs `kvm_nested`), turns swap off
for good, puts the API on the private network and closes the public interface when
`PRIVATE_ADDRESS` is set, makes the pool encrypted (on the devices given, or on a file for a
trial; ADR 0026), downloads Firecracker, its jailer and a guest kernel, installs the binaries
(each checked against the release's `SHA256SUMS-<arch>`), writes `/etc/briqyard/config.yaml`
(`0600`) and the systemd unit, and starts `briqyardd`.
The pool's key is the fleet's for this host when `FLEET_URL` is set (asked with
`BRIQYARD_TOKEN`, never written on the host); without a fleet, the script makes one in
`/etc/briqyard/pool.key` (`0600`): keep a copy off the host, the pool is unreadable without it.
A pool that exists and is not encrypted stops the script: ZFS cannot encrypt it in place.
Off loopback the API serves TLS with a certificate the daemon makes once (ADR 0020); the script
prints its fingerprint (`== api certificate`, `sha256 <64 hex digits>`).
With `FLEET_URL` and `ADVERTISE` set, the host registers with a fleet, presenting
`BRIQYARD_TOKEN`: the fleet takes the registration only when it expects that token at that
address (the host's `hosts:` entry, below).

| Variable | Default | Meaning |
|---|---|---|
| `BRIQYARD_POOL_DEVICE` | none (a file, `BRIQYARD_POOL_FILE_GB`, 50) | One device, or two comma-separated for a mirror (ADR 0028): a partition, an empty disk, or a disk with the OS on part of it, whose largest free space (10 GB or more) becomes a `briqyard-pool` partition. Mounted, swap, RAID or LVM members, any filesystem and a pool not imported (a re-run with the pool exported: `zpool import byard`) are refused; nothing is overwritten |
| `BRIQYARD_RELEASE`, `BRIQYARD_RELEASE_TOKEN` | `./bin` | Where the binaries are; each checked against the release's `SHA256SUMS-<arch>`. The token (contents read) fetches a private GitHub repository's release through its API |
| `BRIQYARD_ARC_GB` | 10 % of memory, 1 to 16 | The ZFS cache's ceiling (`/etc/modprobe.d/briqyard-zfs.conf`); the daemon's default capacity leaves it out |
| `PRIVATE_ADDRESS` | none | The host's address on a private network, with its prefix (`10.42.0.11/16`): `LISTEN`, the endpoints and `ADVERTISE` default to it, and the public interface takes SSH and `PUBLIC_TCP_PORTS` only (`nft list table inet briqyard_host`, loaded by `briqyard-firewall.service` at boot) |
| `PRIVATE_INTERFACE` | none | Where `PRIVATE_ADDRESS` is put (netplan, `/etc/netplan/60-briqyard-private.yaml`) when no interface has it yet |
| `WIREGUARD_PEERS` | none | With `PRIVATE_ADDRESS` and no `PRIVATE_INTERFACE`: the host has no private network and joins the host plane over WireGuard (`briqyard0`, ADR 0113). Comma-separated `PUBLIC_KEY\|TUNNEL_ADDRESS\|ENDPOINT[:PORT]`; the host makes its own key and prints the public one |
| `WIREGUARD_PORT` | `51820` | The UDP port of `briqyard0`, open to the peers' endpoints only |
| `WIREGUARD_ONLY` | none | `1`: set the peers of a host already installed (and its firewall rule), change nothing else. Run it on the fleet's host when a tunnel host joins. `WIREGUARD_PEERS=` set and empty removes every peer, its routes and the firewall rule; unset is refused. A full bootstrap without `WIREGUARD_PEERS` keeps the tunnel and its rule as installed |
| `PUBLIC_TCP_PORTS` | none | Ports the public interface takes besides SSH's own (read from `sshd -T`), comma-separated: an edge's beside the daemon (80, 443, its TCP listeners). Written as `network.host_ports` too |
| `LISTEN` | `PRIVATE_ADDRESS`'s, else `0.0.0.0:7420` | The API's address; TCP endpoints and the HTTP ingress bind the same address |
| `ALLOWED_CLIENTS` | none | Comma-separated IPv4 CIDRs (a bare address is a `/32`) allowed to connect: the fleet's and the routers' networks. Written as `ingress.allowed_clients` |
| `ALLOW_PUBLIC` | none | `1` writes `ingress.allow_public: true`: anyone can connect, a firewall of your own is in front |
| `BRIQYARD_KEY_FILE` | `/etc/briqyard/pool.key` | Without `FLEET_URL`: the pool's key file, made when missing, written as `storage.key: file:…` |
| `FIRECRACKER_VERSION`, `FIRECRACKER_SHA256` | `v1.19.0` and its release digest | Upstream Firecracker and jailer for a local `./bin` install only; release installs require the checked bundle from that release |
| `KERNEL_URL`, `KERNEL_SHA256` | the CI build of `vmlinux-6.18.54` | The guest kernel; the digest is checked after the download |

A public `LISTEN` needs `ALLOWED_CLIENTS` or `ALLOW_PUBLIC`: with neither, the script binds
the API and the endpoints to loopback (the daemon refuses to start on a public bind without
one), and a host nobody reaches is the safe side. Every host runs the same
Firecracker and kernel, so two hosts never differ by the day they were installed; new pins
reach a host through an upgrade (below). The kernel comes from Firecracker's CI bucket until
we build and host it ourselves.

Then, from anywhere that reaches the host:

```bash
export BRIQYARD_URL=https://<host>:7420 BRIQYARD_TOKEN=<token> BRIQYARD_TLS_FINGERPRINT=<fingerprint>
briqyard status
```

The CLI trusts the daemon's certificate by that fingerprint alone. To read it again on the host:
`briqyardd tls-fingerprint`, or `openssl x509 -in /var/lib/briqyard/api-cert.pem -noout
-fingerprint -sha256` (colons and case do not matter).

### Runtime classes (ADR 0088)

A machine that runs a hypervisor of its own (a sandbox that tests briqyard, an emulator) needs
`/dev/kvm`: it is created in the `nested` class (`--runtime-class nested`). Enable the class on
an x86_64 host through its upgrade (the host keeps running; the release must build the class,
and a repeat of `--runtime-class` adds more). The upgrade also keeps every class the host already
serves, and it runs for the version the host already has:

```
briqyard host upgrade h_123456 --release 0.1.19 --runtime-class nested
```

One host per call (`--all` refuses the flag). The bootstrap then downloads the release's
`nested-vmlinux-x86_64`, `nested-modules-x86_64.ext4` and `nested-versions-x86_64.json` (checked
against `SHA256SUMS-x86_64`), keeps them by digest under `/var/lib/briqyard/classes/nested/`,
writes the class into the config and leaves KVM's `nested` on.

A loaded KVM keeps its setting. With `nested` off, the script reloads the module when no machine
runs, and otherwise stops with "reboot the host, then run this again". The upgrade fails before
the binaries, the configuration or the machines are touched (the packages and the module's options
file are already written), and the host is `draining` with that message in its note. Follow
[A reboot](#upgrade) (a reboot stops the machines: drain first, and stop the daemon so they
suspend), upgrade again, then `host undrain`. A class name the release does not build fails the
same way, first.

```yaml
runtime_classes:
  nested:
    kernel: /var/lib/briqyard/classes/nested/<digest>/vmlinux
    modules: /var/lib/briqyard/classes/nested/<digest>/modules.ext4  # optional, needs release
    release: 6.18.54-briqyard-nested       # the modules' directory: uname -r in the guest
    versions: /var/lib/briqyard/classes/nested/<digest>/versions.json # optional: the status shows its OpenZFS version
    nested: true                           # x86_64, KVM's nested parameter on
```

The daemon refuses to start when a class's file is missing, or a `nested` class is configured on
aarch64 or with KVM's `nested` off. `briqyard status` lists the classes (kernel release, OpenZFS
version); `machine ls` has a `CLASS` column. A `nested` machine takes no memory snapshot: a
suspend is a plain stop, and its wake a cold boot. Serve the class on dedicated hosts: a host that
serves it exposes KVM's nested emulation to the machines of that class, and the fleet puts
`default` namespaces elsewhere when a host has room. `briqyard doctor` does not warn about
`nested` on a host whose `/etc/modprobe.d/briqyard-kvm.conf` asks for it. An image's ZFS tools must
be of the OpenZFS version of the class's `zfs.ko` (`status`).

### A registry mirror per region (ADR 0036)

One host of each region runs Zot, a pull-through mirror of Docker Hub, on its private address;
every daemon of the region pulls through it:

```bash
MIRROR_LISTEN=10.0.0.5:7440 bash hack/install-mirror.sh     # on that host, as root
```

```yaml
registry_mirrors:                                             # every host's config.yaml
  docker.io: http://10.0.0.5:7440
```

The script installs the pinned Zot (checked by digest), `hack/mirror/zot.json` with the
address, and the unit `briqyard-mirror` (data in `/var/lib/briqyard-mirror`); it refuses a
public address: the mirror has no authentication. Keep port 7440 to the private network in
the host firewall. Down, the daemons pull from Docker Hub as before (`journalctl -u briqyardd |
grep "mirror failed"`); `image_pulled` events say `through <mirror>` when it served.

## Configuration

`/etc/briqyard/config.yaml`; every field has a default.

| Field | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:7420` | The API. A public address is refused without `ingress.allowed_clients` or `ingress.allow_public` (ADR 0012). TLS unless loopback or `api_tls: false`; `/metrics` and `/healthz` too |
| `api_tls` | `true` | TLS on a non-loopback `listen`, with the daemon's own certificate (`<data_dir>/api-cert.pem`, made once, ADR 0020). `false`: plain HTTP on any address |
| `token` | none | Required as `Authorization: Bearer` on every request when set |
| `metrics_token` | none | A token of its own for `/metrics`, so a scraper never holds the API's (the API's opens it too: the fleet relays with it, ADR 0054). On a loopback `listen`, `/metrics` and `/v1/openapi.yaml` need no token at all |
| `data_dir` | `/var/lib/briqyard` | State (`state/`), run files (`run/`), image metadata (`images/`), jails (`jail/`). All of it `0700`, root's: records and config drives hold namespace secrets |
| `firecracker`, `jailer`, `kernel`, `init` | `/usr/local/bin/...`, `/var/lib/briqyard/vmlinux` | The binaries and the guest kernel. No `jailer`: Firecracker runs as root (development only) |
| `jail_dir`, `jail_uid_base` | `<data_dir>/jail`, `100000` | Where chroots and memory snapshots go: the daemon mounts `<pool>/jail` there, so they land on the pool, not on `/` (ADR 0014). Each machine gets a uid of its own from this base |
| `runtime_classes` | none | Kernels served besides `kernel` (the `default` class), by name (ADR 0088); see [Runtime classes](#runtime-classes-adr-0088) |
| `kernel_args` | none | Appended to the boot arguments, which start with `console=ttyS0 quiet`: the console carries the kernel's errors and panics only, each line stamped (`printk.time=1`, which tells the kernel's lines from the program's, ADR 0115). `loglevel=7` brings every boot message back (ADR 0093) |
| `pci` | `false` | Firecracker's PCI transport (needs a guest kernel with PCI) |
| `block_queues` | none | Queues of every writable drive (the root disk and the volume), each served by a host thread of its own instead of the VMM thread, at most the machine's vCPUs ([ADR 0183](adr/0183-firecracker-1-19.md)). Read at the daemon's start, applied at a machine's next cold boot; a snapshot keeps the count it was taken with. Absent: one queue on the VMM thread |
| `disk_cache_drop_mb` | `32` | The host drops its cache of a machine's disks (6 GiB of memory or more) once the kernel's records of evicted pages pass this, or its index of cached pages passes twice this, to keep them from filling its VMM's allowance ([ADR 0215](adr/0215-disk-cache-records.md), [ADR 0218](adr/0218-disk-cache-index.md)). `0`: never. Read at the daemon's start |
| `root_disk_gb` | `8` | Size of every root disk (thin). A new machine's root is this size, and an existing machine keeps its own. A new host is bootstrapped with `20`, and `host upgrade` lifts an absent or `8` to `20` (ADR 0155); any other value is yours and stays. The value is part of every image key: the first upgrade that changes it invalidates the host's sealed seeds and named templates, like a new init digest, so follow the init-digest procedure. A config that must stay at `8` needs a release or a per-host procedure that does not lift it |
| `image_keep_days` | `14` | An image no machine uses is removed this long after it was built; under disk pressure, sooner (ADR 0021) |
| `usage_keep_days` | `90` | Closed hours of usage (`GET /v1/usage`) are kept this long, then removed by the tick |
| `events_keep_days` | `7` | Events (`GET /v1/events`, ADR 0019) are kept this long, and at most 100,000 lines per host; whole hours go, the newest always stays. Repeats of `session_opened`, `quota_exceeded`, `ready` and `not_ready` within 10 minutes of their line are one line with `count` (ADR 0047) |
| `image_resolve_minutes` | `10` | A tag's digest is reused this long before the registry is asked again (a `HEAD`, which Docker Hub does not count as a pull); when the registry refuses (a rate limit), the image already on the host serves |
| `conditions.memory_pct` | `100` | `memory_pressure` when committed memory is over this share of capacity (ADR 0021): the fleet places nothing new on the host. Admission never commits past capacity, so at `100` it stays false; set it lower to keep headroom for wakes and starts |
| `conditions.disk_free_pct` | `10` | `disk_pressure` when the pool's free space is under this share of its size: the fleet places nothing new, and unused images go, oldest first, until it is back. `0`: never. A new host is bootstrapped with `20` (the guard fires at 80 % of the pool used), and `host upgrade` adds `20` when the key is absent; an existing value stays |
| `conditions.probes` | none | Local services the daemon asks (ADR 0133), each `{ name, http, interval_sec: 15, timeout_sec: 5, failures: 3 }`: `http` is a URL asked with GET (no credentials or query: the status shows it), a miss is anything but a 200. The condition `name` (a letter, then letters, digits and `_`; not one of the daemon's own) is true after `failures` misses in a row and false on the first success. It has `effect: avoid`: a new namespace goes to another host when one can take it, and namespaces already there still create. Upgrade the fleet first: an older fleet reads any true condition as a pressure |
| `console_max_mb` | `64` | A running machine's console is rotated past this size; one previous file is kept |
| `boot_timeout_sec` | `120` | How long a guest may take to answer after its process starts |
| `boots_at_once` | 1.5 × the threads, at least 2 | Boots run at once; the rest wait their turn, each with the whole timeout. The heartbeat and `/v1/status` report the size and `boot_queue`, the boots accepted and not yet out of the gate (ADR 0130) |
| `backup.store` | none | `s3://bucket/prefix` or `file:///path`; set, `POST /v1/machines/{id}/backups` works. Credentials `BRIQYARD_S3_ACCESS_KEY` / `BRIQYARD_S3_SECRET_KEY` in `/etc/briqyard/briqyardd.env` (root's, `0600`), read at the next start: change them with a hand-over, never `systemctl restart` (ADR 0041) |
| `backup.endpoint`, `backup.region` | none | The S3 endpoint (`https://s3.fr-par.scw.cloud`) and region |
| `backup.keep_snapshots` | `1` | Backup snapshots kept on the host per machine (the newest is the base of the next incremental send) |
| `backup.default_every`, `backup.default_keep` | none | The schedule of a machine created without `backup` (ADR 0023): both or neither, `every` at least `1h`, `keep` at least 1 |
| `backup.at_once` | `2` | Scheduled backups (and expired holders' deletions) the tick runs at once |
| `backup.keep_destroyed_days` | `30` | A destroyed machine's backups stay this long, then go with its holder |
| `suspend_on_sleep` | `false` | Sleep with a memory snapshot: wakes in a quarter second, costs the machine's memory in disk |
| `resuspend_diff` | `false` | Experimental, disposable hosts only (ADR 0188). Try tracked Diff into a reflink on ordinary suspend after a compatible File restore; fall back to Full. Before an older daemon: remove the field, restart this one, and check no record holds `resuspend_intent`. |
| `storage.pool` | `byard` | The ZFS pool or dataset for every disk. Encrypted: the daemon refuses one that is not (ADR 0026) |
| `storage.key` | `file:/etc/briqyard/pool.key` | Where the pool's key comes from when it is not loaded (after a reboot): `fleet` (`POST /v1/hosts/key` on `fleet.url`, with `token`, as the host at `fleet.advertise`) or `file:<absolute path>` (64 hex digits). Not read while the key is loaded |
| `registries[]` | none | `{host, username, password}` for private registries, `host` the registry as a reference names it (`ghcr.io`; `docker.io` for Docker Hub). A pull connects to public addresses only: a registry elsewhere is listed here (`host` alone when it asks for no login; it is spoken to over HTTPS) or is a mirror (ADR 0201) |
| `registry_mirrors` | none | A pull-through mirror per registry, `{docker.io: http://10.0.0.5:7440}` (ADR 0036): an image's content is pulled from it first, from the registry when it fails; a tag is always resolved by the registry, and everything is checked by digest. The mirror gets no credentials |
| `network.range` | `10.64.0.0/10` | Namespace subnets, one /24 each (16,384 namespaces) |
| `network.upstream_dns` | the host's, then `1.1.1.1` | Where the gateway forwards DNS |
| `network.egress` | the default route's interface | Where machines reach the internet |
| `network.policy_forks` | `false` | Admit disk forks of policy-bound machines on their equivalence proof, advertised as `policy_fork_v1` (ADR 0176). Off refuses new ones only; existing ones keep every lifecycle path. Turning it off is not a rollback clearance: see [Upgrade](#upgrade) |
| `network.host_ports` | none | TCP ports of the host's own services (an edge beside the daemon, ADR 0028) that machines with egress `open` reach at the host's addresses, as the internet does; never at a namespace's `.1`. Not the daemon's ports, nor 53 |
| `egress_limits.blocked_ports` | `[25]` | Destination ports no machine reaches on the internet, TCP and UDP (ADR 0018). A machine's own `limits` override each field |
| `egress_limits.new_connections_per_minute` | `0` (none) | New internet connections a machine may open a minute, as many at once |
| `egress_limits.bandwidth_mbit` | `0` (none) | A machine's internet bandwidth, in and out together; at most 100000 |
| `egress_signals.window_sec` | `10` | Seconds in an egress detector window, 5 to 60 |
| `egress_signals.sustain` | `2` | Consecutive windows over a threshold to raise, or under it to clear; at least 1 |
| `egress_signals.new_flows_per_sec` | `1000` | New internet flows a second that raise `new_flows`; `0` disables that signal |
| `egress_signals.packets_per_sec` | `100000` | Original-direction packets a second that raise `packets`; `0` disables it |
| `egress_signals.distinct_addresses`, `egress_signals.distinct_ports` | `1000` | Distinct internet destination addresses or `(protocol, port)` pairs in a window that raise; `0` disables each. An enabled threshold must be below `min(max_tracked, max_tracked_host - 1)` because addresses and ports share the host cap |
| `egress_signals.sample` | `0` | First-seen destinations kept with a raise, 0 to 32, as `<address>:<port>/<protocol>` |
| `egress_signals.max_tracked`, `egress_signals.max_tracked_host` | `4096`, `1048576` | The per-machine cap of each distinct set and the host's total destination-entry cap |
| `disk_limits.bandwidth_mb_per_vcpu` | `32` | MB a second on each disk of a machine (root and volume), per vCPU of its size (ADR 0030). A machine's own `disk_limits` override each field with an absolute value. `0`: none |
| `disk_limits.iops_per_vcpu` | `4000` | Disk requests a second, per vCPU, on each disk. `0`: none |
| `disk_limits.burst_sec` | `10` | Seconds at those rates let through at full speed once after a start, a wake or a change |
| `ingress.tcp_ports` | `30000-32767` | Host ports handed to TCP endpoints (2,768; Kubernetes' NodePort range: under the kernel's ephemeral ports, no well-known service's, ADR 0028). `network.host_ports` must be outside it |
| `ingress.bind` | `127.0.0.1` | Where TCP endpoints listen. A public address is refused without `ingress.allowed_clients` or `ingress.allow_public` |
| `ingress.allowed_clients` | none | The IPv4 networks (`a.b.c.d/n`) that may reach the API, the HTTP ingress and the TCP endpoints; rendered into the daemon's nftables table (`nft list table inet briqyard`). Loopback always may. Empty: anyone who can route to the address |
| `ingress.allow_public` | `false` | Start on a public address with `allowed_clients` empty: a firewall of your own keeps the daemon's ports from the internet |
| `ingress.advertise` | the host's primary address | The address endpoints are reported at (`address` on an endpoint): what a router on another machine dials, a private address when the host has one |
| `ingress.http`, `ingress.domain` | off, `byard.localhost` | The shared HTTP listener and the suffix of its host names |
| `capacity.memory_mb`, `capacity.vcpus` | host memory − `reserved_memory_mb` − the ZFS cache's ceiling (`zfs_arc_max`, when set), (threads − `reserved_threads`) × 4 | What the host hands out; shared vCPUs oversubscribe |
| `capacity.reserved_memory_mb`, `capacity.reserved_threads` | `2048`, `0` | What the host keeps for itself and its other services (an edge: 3072). `memory_mb` plus this plus the ZFS cache ceiling must fit in physical memory, else the host takes nothing new (`memory_protection`: `capacity_exceeds_physical_memory`; the daemon logs the figures): lower `memory_mb` or this, or leave `memory_mb` unset |
| `fleet.url`, `fleet.advertise`, `fleet.region` | none | Register with a fleet every 15 s, presenting `token` and the certificate's fingerprint. `advertise` has the API's scheme (`https://` for TLS), or the daemon refuses to start. An `http://` `url` must be a loopback or private address (ADR 0026) |

## Egress flow signals (ADR 0161)

The daemon measures NAT'd IPv4 internet traffic per start. `via` and `none` machines do not cross that NAT. Every start gets a durable, never-recycled conntrack tag if the 31-bit range is not exhausted; exhaustion leaves starts unmeasured. New flows and original-direction packets use nftables counters keyed by the full run mark. Known counts contribute to the per-machine totals even before a rate baseline exists; stopping retains the last observed totals. Distinct destinations come from conntrack `NEW` events, attributed by that tag.

A window is `exact`, `lower_bound`, or `none`. Kernel overruns, a drain that takes over a second, or a tracking-cap hit make distinct evidence a lower bound: it can raise but cannot clear. Socket loss or backlog discard gives `none`, which breaks both sustain runs without raising or clearing. Nft counter windows continue independently. A stop clears all of the machine's signals; daemon start also begins with none raised.

`egress_signal` is a warning with the measure, value, threshold, window and reading in `data`. `egress_signal_cleared` names its raise. Neither event moves the machine version. `GET /v1/egress-signals` gives `log_id`, the last committed `seq`, and each raised signal's original event sequence and timestamp. Read it, then events after `seq`. Through the fleet use `GET /v1/egress-signals?host=<host-id>` and follow each host separately.

Keep the cursor on either 503. In [unresolved startup](#unresolved-startup), both the snapshot and events return `capacity`. The detector has not started: it reports down and zero completed windows; per-machine flow measurements are absent, not zero. If recovery succeeded but the `host_started` marker has not committed, only the snapshot returns `egress_snapshot_unavailable`. The daemon retries the marker without blocking event reads. Detector-up reports the conntrack subscription only, not snapshot or nft counter availability.

Watch `briqyard_egress_detector_up`, `briqyard_egress_detector_overruns_total`, `briqyard_egress_detector_windows_total{reading}` and `briqyard_egress_detector_tracked`. Per machine are `briqyard_machine_internet_new_flows_total`, `briqyard_machine_internet_out_packets_total`, `briqyard_machine_internet_destinations{kind}` (the last exact window), and `briqyard_machine_egress_signal{signal}`. Destinations never become metric labels; the optional sample lives only on the event and its raised state.

Thresholds are an observation profile, not an abuse verdict. Calibrate them against normal workloads before a control plane acts. The daemon itself takes no action on a signal.

## A proxy in front

Endpoints are plain TCP and HTTP on the host, with no TLS, public names or access control:
those are a proxy's, as an ingress controller's in Kubernetes. The smallest setup is a proxy
on the host itself, the daemon's listeners on loopback. In `config.yaml`, before the first HTTP
endpoint (an endpoint keeps the name it got), then `systemctl restart briqyardd`:

```yaml
ingress:
  http: 127.0.0.1:8080          # the HTTP listener, routed by Host
  domain: apps.example.com      # an HTTP endpoint labelled web is web.apps.example.com
```

```bash
briqyard endpoint add <id> 3000 --http --host web   # web.apps.example.com → port 3000
briqyard endpoint add <db> 5432                     # a host port, 30000-32767: `endpoint ls`
```

HTTP, with [Caddy](https://caddyserver.com) on 80 and 443 (`/etc/caddy/Caddyfile`). Caddy
gets each name's certificate from Let's Encrypt and passes `Host` on as it came, which is what
the ingress routes by. WebSockets and streaming pass through.

```
web.apps.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

A site per name, each with its DNS record to the host. For names made on the fly, a wildcard
record and a wildcard certificate, which needs Caddy built with your DNS provider's module
(DNS-01), in a `*.apps.example.com` site. Access control goes in the site too (`basic_auth`,
`forward_auth`): an endpoint answers anyone who reaches it.

TCP is passed as it is: TLS, when wanted, is the protocol's own (Postgres, Redis). Forward a
public port to the host port the endpoint got, here with nginx's `stream` module
(`libnginx-mod-stream`; the block is top level in `nginx.conf`, not under `http`):

```
stream {
	server { listen 5432; proxy_pass 127.0.0.1:30432; }
}
```

With the bootstrap's firewall (`PRIVATE_ADDRESS` set), the public interface takes SSH and
`PUBLIC_TCP_PORTS` only, set at its first run: `80,443,5432` here, the proxy's ports, never an
endpoint's own (the daemon refuses 8080 and 30000-32767 there).
A proxy on another server reaches the daemon over a private network: `ingress.http` and
`ingress.bind` on the host's private address, `ingress.allowed_clients` the proxy's. With
several hosts, send each name to the host its machine runs on (`briqyard machine ls`, HOST).
A connection to a sleeping machine wakes it, and waits for its boot.

## Where things live

| Path | What |
|---|---|
| `<data_dir>/state/{machines,tenants,endpoints}/*.json` | The records, one file each, written atomically, on `byard/state`; the namespaces' directory keeps its former name (ADR 0055) |
| `<data_dir>/api-cert.pem`, `api-key.pem` | The API's certificate and key (`0600`). Both removed, a new pair is made at the next start: a new fingerprint to pin. The certificate without its key: the daemon refuses to start |
| `<data_dir>/state/usage/<hour>.json` | Each machine's usage in that UTC hour (ADR 0017); the open hour is rewritten once a minute |
| `<data_dir>/state/events/<hour>.ndjson` | The host's events of that hour, one JSON line each, appended and synced (ADR 0019) |
| `<data_dir>/state/events/log_id` | The event log's identity (ADR 0161), 32 hex digits, made with the log and answered in `x-briqyard-log`. An event whose line could not be written is warned about ("event not written"), announced to no one and has its seq spent; a read's cursor stays at the last line written, and moves only when a line is committed (a folded flip takes a seq and no line). Removing the events directory is a new log: readers that see the new identity read from the start |
| `<data_dir>/run/<machine>/` | On `byard/run`: `console.log` (the guest's serial console and Firecracker's log, timestamped; a runtime line has `!` after the timestamp, ADR 0115), `firecracker.fifo` (Firecracker's log, read into the console; in the jail's root when jailed), `console.<offset>.log` (the previous file, rotated at `console_max_mb`, named after where it starts in the console), `config.tar` (the config drive, `0600`), sockets when not jailed |
| `<jail_dir>/firecracker/<machine>/root/` | The chroot, on `byard/jail`: kernel, config drive (`0400`, the jail's user), device nodes, sockets, `snap.state` and `snap.mem` while suspended |
| `<jail_dir>/firecracker/<machine>/snapshots/` | `<snap>.state` and `<snap>.mem` of each snapshot taken with memory (ADR 0031); `<data_dir>/run/<machine>/snapshots/` without the jailer |
| `<data_dir>/images/meta/*.json` | What each image is, on `byard/images`, with the extraction scratch (`extract-*`) |
| `byard/jail` | A filesystem mounted at `jail_dir`: `zfs list byard/jail` is what the jails and the suspended machines hold |
| `byard/state`, `byard/run`, `byard/images` | Filesystems mounted at `<data_dir>/state`, `run`, `images`: nothing the daemon writes about a machine is on `/` (ADR 0026). Never mounted over files: a directory that already holds some is refused at start |
| `/etc/briqyard/config.yaml` | The config (`0600`: the host's token is in it); `pool.key` beside it on a host with a file key |
| `byard/images/<key>` | A root disk per image, with its `@base` snapshot |
| `byard/m/<machine>/root`, `.../data` | A machine's disks |
| `byard/m/<machine>/root.r_<n>`, `.../data.r_<n>` | Disks a restore retired, kept while a newer snapshot or a fork needs them (ADR 0031) |

The pool is encrypted (`zfs get encryption,keystatus byard`): after a reboot its key is not
loaded, and the daemon loads it before anything else, from `storage.key`. Without it the
daemon serves nothing, logs `pool locked` at `error` with why, and tries again (5 s, doubling to
a minute); the fleet sees the host `down`.

Every disk is a ZFS zvol: `zfs list -t all -r byard` shows them, `zfs get used,referenced` what
they take. A machine's `fork-*` and `s_*` snapshots on its disks are its forks' and its own: a
`fork-*` goes with the last machine cloned from it, an `s_*` with `briqyard machine snapshot rm
<id> <snap>` (or what a retired disk still needs, with that disk); the daemon's start removes
what a failed destroy or a crash left. A `.next` dataset is a restore under way.

## Upgrade

Before a warm-catalog change, `briqyard warm-maintenance` against the source daemon reports its loaded configuration identity and conservative eligibility (ADR 0123). An observation is not a permit. SIGUSR2 takes warm then namespace admission and checks again, retaining both through exit. Desired pools, warm machines (including claimed/failed slots), holds, pending assignments or run authority refuse handover even with a compatible replacement. Settle ownership through its normal lifecycle; never remove records or owner workloads to force eligibility. Malformed, inaccessible, over-budget or inconsistent state is unknown and refuses. Older daemons do not enforce this check during their own replacement.

A host that holds a policy fork's record, in any state, hands over only to a daemon that answers `briqyardd policy-fork-capabilities` with `policy-fork-v1` (ADR 0176): an older release is refused (`handover refused; daemon remains serving`), and so is a machine inventory that cannot be read. The way out is `network.policy_forks: false` and a roll forward; removing the key does not clear the records. Never stop, swap and start the daemon outside the hand-over on such a host: an older daemon withholds the forks and refuses to serve the host.

Through the fleet, one host or every host, machines running (ADR 0027). The fleet first, then
the hosts: a host is never newer than its fleet.

```bash
briqyard-fleet --version                                  # on the fleet's server: upgrade it first
briqyard host upgrade h_123456 --release 0.2.0            # or a release URL
briqyard host upgrade --all --release 0.2.0               # every ready or draining host, by id, one at a time
briqyard host upgrade h_123456 --release 0.2.0 --runtime-class nested   # and start serving a class (ADR 0088)
briqyard host ls                                          # VERSION, and each host's note
```

The init's digest changes only when the init does (ADR 0101), so a release that does not touch
the init, its dependencies or the toolchain keeps its seeds. `RELEASING.md` says how to check.

A release whose init has another digest moves the init digests of the host's configuration
itself (ADR 0172): the values of `templates.sandbox_recipes[*].init_sha256` and
`templates.init_ready_init_sha256` that equal the digest of the init the host runs become the
installed init's, so the host keeps offering its profiles after the hand-over. Nobody edits them
by hand on a registered host. The seeds sealed on the previous init are refused at launch (a
cold start) until they are sealed again.

A release that changes the boot identity (ADR 0087: the CPU template) makes every seed sealed
before it refused by name. With a control plane that names seeds in its creates: it stops naming
them first (its creates boot cold), then the hosts upgrade and the seeds are sealed and qualified
again, then it names the new ones. ADR 0206 changes the template too: a machine suspended before
the upgrade keeps its memory, as long as the host kernel, the guest kernel and Firecracker stay the same. After a rollback, one suspended by the newer daemon boots cold,
unless it still had the older template. A running or resumed machine takes the new template at its
next cold boot.

What one upgrade does (`POST /v1/hosts/{id}/upgrade`; the call answers when it is done):

| Step | |
|---|---|
| Prepare | The embedded installer downloads and verifies release binaries, checked runtime, kernel and requested nested assets while the host retains its state. It reserves host installation and binds a one-use receipt to the files, release, pins, classes and current config |
| `upgrading` | Placement stops; the host's machines are served |
| Install | `hack/bootstrap-host.sh` over SSH with the release (`bootstrap.ssh_key`, the pinned host key), packages and host provisioning, then the exact prepared artifacts put in place by a rename, the unit. No artifact downloads in this phase |
| Hand-over | The script sends the running daemon SIGUSR2: it stops accepting, drains for up to 2 s, exits 75 and leaves every machine running; the unit starts the new one at once, which adopts them. Its listeners stay in systemd's store meanwhile (ADR 0051) |
| Back | `briqyardd --version` over SSH, then a heartbeat from a new start of that version that stopped nothing, within 5 minutes |
| Completion | With `stay_draining: true`, the host stays `draining` for external checks. Otherwise it is back in its state; its note says `upgraded to <version> at <time>; machines handed over: N` |

For external verification before readmission:

```sh
briqyard host upgrade h_123456 --release 0.2.0 --stay-draining --require-ready
# Verify the host and preserved workloads, then:
briqyard host undrain h_123456
```

The CLI requires `prepared_upgrade_v1: true` from the running fleet's `/v1/status`
before dispatch. API callers must do the same: an older fleet ignores unknown request
fields and could restore `ready` early. The capability is false for custom bootstrap
scripts, which refuse either safety option when true. Omitted or false keeps existing behavior.
`--require-ready` refuses a host already drained when the runtime takes ownership,
before preparation. Omit it only with authority to upgrade a pre-existing drain. A lost upgrade response permits
observation and verification only, never automatic redispatch.

The install also sets the host CPU policy (ADR 0150): boost on (`cpufreq/boost` or
`intel_pstate/no_turbo`), the `performance` governor on every policy, and
`/etc/tmpfiles.d/briqyard-cpu.conf` so every boot sets them again. `== cpu performance` prints what
it applied. `warning: the kernel refuses boost` means the firmware started with boost off: amd-pstate
keeps it off for that boot, so enable Core Performance Boost in the firmware and reboot the host,
drained.

The install is also what sets the memory prerequisites (ADR 0065): the unit's
`OOMScoreAdjust=-900` before the new daemon starts, then swap off, KSM and `systemd-oomd`
stopped and masked, `zfs_arc_max` set. A binary replaced without it (by hand) leaves
`memory_protection` true (`supervisor_oom_preference_unset`, `host_swap_enabled`,
`arc_ceiling_unverified`, …): the host serves its machines, takes nothing new, and the fleet
places nothing there. Run the bootstrap, or the missing step, and the condition clears on the next tick.

A preparation failure leaves admission unchanged and returns its reason. After admission withdrawal, a failure leaves the host `draining` with the reason in its note: fix it, then
`briqyard host undrain <id>`. `--all` stops at the first failure and names the hosts left. One
upgrade at a time per fleet. A static host (`hosts:`) needs the fleet's SSH key in root's
`authorized_keys`; its host key is pinned at its first upgrade. After a roll, set
`bootstrap.release` to the release, for the hosts added next.

A release is a URL where `<binary>-linux-<arch>` are (`briqyardd`, `briqyard-init`, `briqyard`,
`briqyard-fleet`) and `firecracker-checked-linux-<arch>.tar.gz`, all covered by
`SHA256SUMS-<arch>`, or a version of the project's releases; a
private repository's is read with `bootstrap.release_token`. Without a fleet, on the host:
`BRIQYARD_RELEASE=<url> bash bootstrap-host.sh` does the same install and hand-over.

Standalone installation retains its provisioning and download flow. An installed host can
also use the same preparation protocol directly. Set a fresh 32-character lowercase hex
`BRIQYARD_PREPARE_ID`, `BRIQYARD_INSTALL_PHASE=prepare`, and `BRIQYARD_RELEASE` when running
the current bootstrap. Then run it with the identical identity, release and runtime/kernel
settings and `BRIQYARD_INSTALL_PHASE=activate`. Keep admission withdrawn during activation.
`bootstrap.script` overrides retain their single invocation after withdrawal; custom scripts
are not assumed to implement preparation.

The root-private `/etc/briqyard/prepared-upgrade` reserves all current installer operations
between phases. A completed receipt expires after one hour. A new install may remove an
expired completed preparation under the installer lock. Changed config, files, identity,
settings, symlinks or an expired receipt refuse activation. Activation consumes the receipt
before provisioning; a lost response is never permission to replay it. A killed preparation
or activation can leave this single directory without a usable receipt. Inspect the running
installer, installed version, config and daemon start before recovery. With no installer
running, take `/etc/briqyard/runtime-install.lock` exclusively and explicitly discard that
directory before a fresh operation. Do not edit a receipt to resume it.

Preparation changes no packages, firewall, live config, executables or guests. Package and
host provisioning still occur after withdrawal and can perform network requests. Preparation
is not zero downtime: long daemon streams still end at handover's bound, and admission for
namespaces pinned to the host still needs a future handover mechanism.

### Upgrade timing records

`GET /v1/hosts/{id}/upgrade` returns the latest attempt's safe structured phase observations.
The fleet retains every attempt under `state_dir/upgrade-timings/<hex-host-id>/*.jsonl`.
Archive those files with the registry when comparing upgrades. Each record has UTC time;
completed phases have monotonic `elapsedMs` and `succeeded` or `failed`. An unmatched
`running` is unknown, including after a fleet interruption or telemetry persistence failure.
No failed attempt is overwritten. See [ADR 0137](adr/0137-durable-upgrade-phase-observations.md)
for phase boundaries and storage failure semantics. The CLI still prints the lifecycle note;
fetch the timing endpoint with the same authenticated client for machine-readable records.



From v0.1.11, a release install requires the checked Firecracker bundle; a missing bundle is
an error, with no fallback to upstream binaries. Both Firecracker and jailer are checked by
digest, even when the upstream and checked builds print the same version. The package includes
production seccomp bytecode and its source, build provenance, the validation receipt, the
source pin and patch series, and upstream LICENSE, NOTICE and THIRD-PARTY files.

Firecracker, jailer and init are staged at `/usr/local/lib/briqyard/runtime/<sha256>/<name>`.
The kernel keeps its configured path when its digest matches; a changed kernel is staged at
an immutable path too. The script validates a candidate configuration with the new daemon,
then atomically renames that configuration before the existing SIGUSR2 handover. The previous
configuration remains at `/etc/briqyard/config.yaml.before-<sha256>`. Before replacing any
installed executable, the script also retains the previous configuration and installed
`briqyard`, `briqyard-fleet` and `briqyardd` in the printed `/etc/briqyard/rollback.<suffix>`
directory, with `SHA256SUMS`. A backup failure prevents activation. A failure during binary
or configuration replacement restores that set automatically only when its daemon passes
all current assignment protocol probes. A weaker retained daemon is refused before any
restoration; the compatible replacement stays installed and the activation reports failure.
If restoration cannot finish, the error names the retained set for recovery. The running
daemon is not signalled on those failures. Old runtime files remain
in place: an old daemon's launch or image pull may still read them after staging starts. Do
not remove or overwrite those inputs during an upgrade. Runtime path edits preserve all
other configuration text and scalar spellings, including credentials. Root merges, anchored
or aliased runtime paths, multiline runtime values and ambiguous duplicate runtime keys are
refused before activation; write those four paths as ordinary single-line scalars first.
Retention cleanup is manual, after
all old processes and builds finish and rollback is no longer needed.

**Preparing a release.** Pushing a version tag builds native x86_64 and aarch64 candidates in
`release.yml`: the pinned checked Firecracker is validated and built once per architecture,
and each resulting package joins that architecture's checksums. The workflow creates a GitHub
draft release and a version-only fleet image. Neither publishes a stable GitHub release nor
moves the fleet's `latest` tag. A draft can be installed using `BRIQYARD_RELEASE_TOKEN` with
access to that draft; use a task-owned fixture, retaining its previous configuration and
binaries for rollback.

Before promotion, qualify the exact release digests on the previous release: a running VM
must survive daemon handover with its process unchanged, suspend/resume across the upstream
to checked transition must establish compatibility or the safe cold fallback, and template
clock, network and vsock overrides must work. Exercise rollback using the retained prior
configuration and binaries, with immutable runtime inputs still in place. Do not run an old
bootstrap script over the new immutable inputs. These gates do not change `bootstrap.release`
or touch other hosts.

After those checks pass, publish the same draft (`gh release edit <tag> --draft=false
--latest`) and promote the already qualified fleet manifest, without rebuilding it:

```bash
image=ghcr.io/briq-cloud/briqyard-fleet
# Record the version manifest digest during qualification; promote that exact digest.
docker buildx imagetools create --tag "$image:latest" "$image@sha256:<qualified-digest>"
```

For a prerelease, publish with `--prerelease --latest=false` and leave the fleet's `latest`
tag unchanged. Set `bootstrap.release` only after qualification and publication.

What the machines see:

| | |
|---|---|
| Running | Nothing: no reboot, no pause |
| Their clients | Nothing refused: a connection or an API call made during the hand-over waits for the next daemon (its log: `serving again`, `gap_ms`). A connection through the ingress open more than 2 s after the signal is reset |
| Suspended | Resumed at their next start when Firecracker and the host kernel are the same; booted cold otherwise (`starting` says so) |
| Their init | The one in their root disk until it is made again (an image change); `init_version` on the machine |
| Their Firecracker | The process they booted with until their next start; `vmm_version` on the machine, the host's in `briqyard status` |

Before it serves, the new daemon waits out every command granted before the signal (ADR 0124). When the old daemon held every machine, it leaves `handed-over-fence` in the run directory (ADR 0156), and the new one waits only the remainder of the longest command, nothing on a quiet host: `hand-over fence witness accepted` with `wait_ms`. After a crash, a reboot, a hand-over past 60 s or any mismatch it waits the full 60 s (80 s with renewable receipts) plus the wall recheck: `hand-over fence witness not used` says why. On a staging host that full drain was 60.5 s of an 86 to 91 s gap, the rest being recovery and adoption.

Each binary says what it is: `briqyardd --version`, `0.1.0+fdad892eeefa` (release and commit).
The wire between versions is additive (ADR 0027): a newer daemon reads every init in use, a
newer fleet every host one version behind. A caller uses a field new in a release once
`host ls` shows every host on it: an older host ignores a field it does not know. A
configuration field new in a release goes into the file after the upgrade (an older binary
refuses it), and out of it before a rollback. The fleet's
[`retirement_floor`](FLEET-OPERATIONS.md#permanently-retire-a-host-id-adr-0165) is an exception:
keep it and use a fleet binary that enforces it. For releases with checked runtime packages,
a rollback uses the current bootstrap and a compatible release. Every managed replacement,
including automatic rollback, must return the exact successful answers to
`assignment-capabilities`, `assigned-run-capabilities` and
`assigned-run-lifecycle-capabilities`. Empty state, a stopped daemon and draining do not
permit a weaker candidate. State may advance after inspection or a daemon may restart
before executable replacement, so sampled state never reduces these requirements.
Downgrades to binaries without all three protocols are unsupported.

Updated installers serialize on the root-owned
`/etc/briqyard/runtime-install.lock`. The lock covers preflight, rollback capture, executable
replacement, handover and failure cleanup. Keep the staged daemon private and unchanged
between its capability checks and installation. Use the current bootstrap for recovery;
do not copy retained executables directly over the installed files or use an older bootstrap
to bypass its compatibility checks. The printed rollback directory and its checksums remain
available for inspection and recovery with a compatible daemon.

Do not delete that rollback directory or its referenced runtime inputs until the rollback
window is closed.

**A reboot** (an OS upgrade; a host kernel upgrade is its own step, see A host kernel change below): `briqyard host drain <id>`, then on the host
`systemctl stop briqyardd` (every machine suspended; one the stop could not end, or ran out of its 60 s for, is named with its reason in the `host_stopped` warning event and one `machines left running at shutdown` log line, and the next daemon adopts it when its process is still up and answering, ends it and marks it stopped when the process is up but does not answer or its record was `stopping` or `starting`, and marks it stopped when the reboot already killed the process), the upgrade and the reboot; the daemon's
start boots again each machine it stopped whose sleep window had not run out (cold, the kernel
changed), and `briqyard host undrain <id>`. `systemctl restart briqyardd` by hand does the same
without the reboot: a quarter-second pause per machine. A daemon that crashes leaves its
machines running (`KillMode=process`), and the next one adopts them.

**Security updates** (unattended upgrades) land on disk and never restart anything on their
own (ADR 0050): the bootstrap keeps needrestart off `briqyardd` and `briqyard-fleet`
(`/etc/needrestart/conf.d/briqyard.conf`), and `Unattended-Upgrade::Automatic-Reboot` stays
false. The daemon picks an updated library up at its next `host upgrade` (the same release
again is fine) or reboot. `briqyard doctor` warns when either would happen on its own.

**A host kernel change** (or a microcode change) invalidates every memory template sealed on the
host. A template records the host kernel (the boot identity's `host_kernel`) and the CPU's model,
flags and microcode (its fingerprint). A clone from it under another is refused with 400
`memory template boot identity is incompatible` or `memory template provenance/profile is
incompatible` (ADR 0154). The daemon logs nothing for it: every create that names such a seed
fails until the seed is sealed again.

The bootstrap therefore holds the packages that select a kernel or microcode (`apt-mark hold`):
every installed `linux-` metapackage that depends on a versioned kernel package, directly or through another one (GA, `-hwe-`, `-edge`, and `-virtual` whatever kernel it pulls; a package that only builds against the kernel, such as `zfs-dkms`, is not one), the running release's own
image, modules and headers packages, and `intel-microcode` and `amd64-microcode`. One selection
serves the bootstrap and `KERNEL_ONLY=list`. The hold keeps apt, apt-get and unattended-upgrades from changing
those packages, and nothing more: a firmware update still changes the microcode, and the boot
identity also holds the VMM and guest kernel digests. After any reboot, clone once from each
seed of the host before it takes creates again. Security updates for other packages still land,
and microcode and kernel fixes wait for the step below.

The same script runs that selection on a host already installed (use the `bootstrap-host.sh` of
the release it runs; `hold` and `upgrade` take the installer lock, `list` changes nothing):

```sh
KERNEL_ONLY=list bash bootstrap-host.sh    # the packages, one per line; stderr: the running kernel and the one the next reboot boots
KERNEL_ONLY=hold bash bootstrap-host.sh    # hold them (the full bootstrap and `host upgrade` do it too)
KERNEL_ONLY=upgrade bash bootstrap-host.sh # unhold, `apt-get install` them by name, hold them again
```

A host installed before ADR 0154 is held by `KERNEL_ONLY=hold`, or by its next
`host upgrade`. `hold` and `upgrade` wait for a running unattended-upgrades run (`apt-daily-upgrade.service`, up to ten minutes) before they change a hold, and `upgrade` waits for the dpkg lock. An update that starts in between is not prevented: the pending-kernel warning below is what shows it. The bootstrap, `KERNEL_ONLY=hold` and `KERNEL_ONLY=list` warn when the next reboot boots a kernel
other than the running one: that is a move, whether or not anyone planned it. A kernel or
microcode move is a step of its own, on one host at a time:

1. `briqyard host drain <id>`, and stop the daemon (see A reboot).
2. `KERNEL_ONLY=upgrade` (skip it when the kernel to boot is already installed and pending: the warning names it). It holds the packages again when it ends, and when it fails. Read the kernel the next reboot boots in its last line, and stop if it is not the release you intend.
3. Reboot. Check `uname -r` is that release.
4. `KERNEL_ONLY=hold`: it holds the new release's own packages and releases the previous release's (the names it recorded in `/etc/briqyard/kernel-holds`; a package you had held before the bootstrap came, a fallback kernel for instance, is never recorded and is left alone. A hold is only a flag, so one you make after the bootstrap recorded the package looks like its own: to keep an old kernel, delete its line from that file before this step), so apt can remove the old kernel.
5. Seal the host's memory templates again, qualify them, and point the control plane at the new seeds (see A release that changes the boot identity). Then `briqyard host undrain <id>`.

A host from before ADR 0014 (jails on `/`): stop the daemon and empty `jail_dir` before the
first start that mounts `byard/jail` there, or the old files stay hidden on `/` and the
machines suspended then boot cold.

## Volume lineages

A host keeps a lineage under `<pool>/v/<id>` and its private record under `state/lineages`.
`POST /v1/machines` with `volume.from: {lineage, empty}` clones its head unless `empty` is
true. A missing lineage, a deleting lineage or a head larger than the requested volume starts
empty and records `volume_from` with no generation. These machines cannot be forked,
snapshotted or backed up.

Stop a machine cleanly before `DELETE /v1/machines/{id}?publish=<lineage>`. The answer names
the accepted generation and its monotonic sequence, or a null publication. `briqyard lineage
ls`, `lineage rm --host HOST` and `machine rm --publish LINEAGE` cover the same operations through
the fleet. The caller names the lineage host; the fleet keeps no lineage index. Lineages have
no backups and are not covered by a namespace quota. Host free-disk reports account for the
head and each generation pinned by a reader.

## Backups

With `backup.store` set, `briqyard machine backup <id>` (`POST /v1/machines/{id}/backups`)
snapshots the machine's disks and streams them to the store: whole the first time, then only
what changed since the last backup whose snapshot is still on the host (`zfs send -w -i`: raw,
the pool's ciphertext, ADR 0035).
Each backup is a record (`backups/<machine>/<id>.json`: ids, names, sizes, the chain in clear;
the machine's spec, its env and files, sealed under the pool's key) plus one object per disk. A backup of a
running machine freezes its filesystems around one snapshot of both disks. The record reports
`consistency` (`filesystem`, `synced`, or `unsynced`) and a fallback reason. Old or unresponsive
inits fall back to `unsynced`.

Disk-only snapshots, backups and disk forks of a running source use a frozen copy by default.
A busy source pays more: our 4-vCPU bench measured about 450–600 ms added latency,
versus about 42 ms for an idle source. These are relative figures from shared runners,
not hardware guarantees. Set `consistency: "unsynced"` explicitly in the snapshot or backup
request, or in the fork specification, to skip guest sync and freeze and accept
`unsynced` copies.

Application consistency remains the application’s responsibility. A stream goes up
in 32 MB parts, four at a time, each request tried again with backoff for up to 10 minutes
(ADR 0034). Give the bucket a lifecycle rule that aborts incomplete multipart uploads after a
day: a daemon cut mid-upload leaves one.

`briqyard machine backups <id>` lists them, from the store, so a machine that no longer exists
still has them. `briqyard machine restore --from <machine id> [--backup <id>] --namespace T --name
N` makes a new machine from one (`POST /v1/machines` with `restore`): the whole chain of
streams is received into fresh datasets, and the image, command, env, files, size and volume
come from the record unless the request sets them. Any host that reaches the store can
restore, which is how a machine moves off a dead host.

### On a schedule (ADR 0023)

A machine with `backup: {every, keep}` (`machine run --backup-every 6h --backup-keep 4`,
`machine set-backup <id> --every 1d --keep 5`, or `--off`) is backed up by the daemon's tick,
with or without the control plane: `every` after its last backup. Failures (`backup_failed`,
a warning event) retry after 15 minutes, doubling after consecutive failures up to a day
(ADR 0203). `briqyard_machine_backup_consecutive_failures` reports nonzero streaks.
The tick admits `backup.at_once` jobs, with at most two uploads. For S3, a per-disk
stream estimate over 125 GiB refuses the backup before any stream is sent. A machine with no process
(stopped, created) whose disks wrote nothing since its last backup is not backed up again.

| Retention, `keep` 2 | sent | in the store |
|---|---|---|
| 1st | whole | 1 |
| 2nd | from 1 | 1 2 |
| 3rd | whole | 1 2 3 (2 is kept, 1 is its base) |
| 4th | from 3 | 3 4 |

Every `keep`-th backup is whole; after each backup, what is neither among the newest `keep`
nor a base of one goes (`backup_deleted`, `retention`). The store holds `keep` to
`2·keep − 1` backups, each restorable. `briqyard backup rm <machine> <backup>` deletes one;
refused while another continues from it, `--chain` deletes those too.

A destroy keeps the machine's backups for `backup.keep_destroyed_days`: a holder
(`state/holders/<id>.json`) keeps them listed (`briqyard backups --namespace T`, `--machine ID`
for one machine's, each with `deletes_at`) and counted in the machine's usage buckets
(`backup_gb_hours`). Through a fleet, `backup rm` of a destroyed machine's backup names its
namespace (`--namespace`).

In the store, per machine: `backups/<machine>/<id>.json` (the record) and
`backups/<machine>/<disk>/<id>.zfs` (a stream, `root` or `data`). Ids are times to the
millisecond, `20261021T101500.123Z`. A deletion removes the streams first, then the record.

### Qualify workload restores

Run from a checkout matching the installed runtime. Requires Python 3, a reachable
API, permission to create and destroy machines, a configured backup store and the
host's registry mirror. It uses stock digest-pinned Postgres and Python images,
512 MiB guests, 1 GiB data volumes and the host's normal root disk size. Up to three
guests coexist. It writes only into fresh `restore-q-…` namespaces. It deletes its
machines and backup chains on success, failure and handled signals. An unreachable
API can prevent cleanup: use the namespace and machine ids in `results.jsonl` to
finish it; never delete another run's namespace. Do not kill the harness with SIGKILL.

```bash
BRIQYARD_URL=https://fleet.example.com BRIQYARD_TOKEN="$BRIQYARD_TOKEN" \
  python3 hack/restore-qualify.py --rounds 3 --output restore-evidence
```

Use `--cafile /path/to/ca.pem` for a private CA. Tokens can stay in the environment;
never put one into a report. The output directory must not already exist. Keep its
`ledger.jsonl`, `results.jsonl`, file manifest and guest logs together. Exit 0 requires
all selected checks and cleanup. A fallback to `unsynced`, missing pre-request data,
a hole, a failed integrity check or an inconclusive loss control fails the run.
Files, synced copies, three ordered two-disk samples, the unsynced fork control,
Python startup, Postgres and the chain are always required. `--require` adds named
checks; a skip never satisfies one. `--rounds` defaults to one; three gives
independent Postgres ledgers and chains, with per-round settings, payload and
amcheck evidence. Each backup is one sampled snapshot instant.
Read `lost_ack_ids`, `loss_window_seconds` and `backup_start_to_last_ack_seconds`
together: the window is the span of missing acknowledgements, not a promised RPO.

For two hosts, use a fleet with distinct existing regions and a shared backup store:

```bash
BRIQYARD_URL=https://fleet.example.com BRIQYARD_TOKEN="$BRIQYARD_TOKEN" \
  python3 hack/restore-qualify.py --source-region source --destination-region target \
  --require offhost --rounds 3 --output restore-offhost-evidence
```

The source must use a fleet-held pool key (`storage.key: fleet`). The harness
destroys its source machine after backup, then requires the restored ledger on a
different host in a new namespace. Choose regions that identify the intended
hosts; the harness does not change placement or host settings. Omit
`--store-transfer`: that option belongs to the disposable CI directory-store fixture.
Run without `--allow-daemon-kill` on shared hosts. The kill check is disabled by
default and additionally requires the disposable native CI environment; it kills
only the daemon and this run's exact ZFS sender, never a name pattern. The CI-only
`--source-offline-hook` additionally stops the source daemon for off-host restore
and restarts it for cleanup. Omit that option on shared hosts.
Native CI requires `failure` in its single-host run and `offhost` in two-hosts.
Interruption output distinguishes removed published streams from temporary uploads
and local snapshots allowed to remain by ADR 0100, and verifies a new backup after
recovery. The CI source outage stops only the daemon, leaving its pool up. The
destination shares a registry mirror, so this does not prove an absent image cache.

Collect real allocated disk sizes, object-store latency, restore-to-first-query times
and seconds per stream GiB on the real hardware. CI uses small workloads and a
QEMU second host; it provides no real-host performance or capacity qualification.
There are no performance pass thresholds. See ADR 0103 for the consistency promise.

The state itself (`state/`) is small and lives only on the host; a lost host loses the records
of machines that were never backed up, and their disks. A machine's own `POST
/v1/machines/{id}/snapshots` is a local snapshot of its disks: instant, copy-on-write, not a
backup until sent elsewhere. A restore to one (`briqyard machine snapshot restore <id> <snap>`)
keeps the backup chain correct: the next backup continues from the newest backup made before the
snapshot, or is whole.

### Backup-object census (ADR 0083)

With a backup store configured, a daemon attempts one bounded read-only census daily, first
one day after startup. A busy backup gate skips the attempt; shutdown closes admission and
drains already admitted work. Active work is limited to 30 seconds, 4,096 listed objects,
64 KiB per metadata record and 8 MiB total reserved metadata reads, one request at a time.
SDK listing pages and transport buffers are additional overhead.

`briqyard_backup_census_*` gauges expose the last attempt's scalar observations, without
object keys, machine/namespace labels, names, sealed metadata or key IDs. Check
`finished_timestamp_seconds`, `failed`, `enumeration_complete` and `metadata_complete` before
interpreting counts. Before an attempt or while unsettled, coverage is unknown; after two
days or a backwards clock step it is incomplete. A timeout/failure clears coverage.
Missing streams, size mismatches and unresolved chains warrant investigation; this is no
content-hash, encryption or restore test. `local_activity` flags some local backup races,
not all races. Unreferenced streams may still be publishing. Unresolved owners may be on
another host or retained by authorities unavailable here. Exhaustion is not atomic coverage.
`global_ownership_qualified` and `deletion_qualified` always remain zero, including on quiet,
repeated scans. No count authorizes deletion. Other prefixes, versions, multipart uploads,
registry backups, operator archives and local backing/reference scopes are excluded.

## Watch

- `GET /healthz`: the daemon is up. `GET /v1/status`: capacity, use, free disk, `cpu` (busy
  threads over the last minute, ADR 0216; Linux only), `conditions`.
- `GET /metrics`: Prometheus text, from the tick's last measure (15 s; a scrape probes
  nothing). `metrics_token` gives the scraper a token of its own.

  | Series | Labels | What |
  |---|---|---|
  | `briqyard_machines`, `_total`, `_suspended` | `state` | machines on the host |
  | `briqyard_machines_stopped` | `reason="user\|idle\|exit\|host"` | stopped machines by why; `idle` is asleep |
  | `briqyard_memory_mb`, `briqyard_vcpus` | `kind="used\|capacity"` | committed to running machines, handed out |
  | `briqyard_pool_bytes`, `briqyard_disk_free_mb` | `kind="size\|used\|free"` | the pool |
  | `briqyard_host_condition` | `condition` | 1 while true |
  | `briqyard_host_health_read` | `source="md\|zpool\|root\|nvme"` | 1 when the last read of that source of disk health succeeded (ADR 0209) |
  | `briqyard_host_md_{healthy,missing_disks,failed_disks}` | `array` | the md arrays |
  | `briqyard_host_zpool_state` | `pool`, `state` | 1 for the state the pool is in |
  | `briqyard_host_root_bytes` | `kind="size\|used\|avail"` | the root filesystem |
  | `briqyard_host_nvme_{percentage_used,available_spare_percent,spare_threshold_percent,critical_warning,media_errors_total}` | `device` | each NVMe drive's health log |
  | `briqyard_events_total` | `type`, `reason` | events since the daemon started, folded repeats included |
  | `briqyard_dns_forwards_dropped_total` | | guest DNS queries dropped at a forward limit (ADR 0197) |
  | `briqyard_{boots,resumes,suspends,execs,starts_failed,backups}_total`, `briqyard_namespaces`, `briqyard_endpoints` | | counts (`execs`: exec sessions included) |
  | `briqyard_cgroup_leaves`, `_idle` | | VMM cgroup leaves on the host, and those no running VMM explains (0 when nothing leaks; ADR 0099) |
  | `briqyard_cgroup_leaves_{retired,retire_failed}_total` | | leaves removed after their VMM went, and removals the kernel refused (retried 15 s later) |
  | `briqyard_disk_cache_{drops,drop_failures}_total` | | drops of the host's cache of a machine's disks, and those that failed (ADR 0215) |
  | `briqyard_disk_cache_behind_total` | | looks that found more than five times the drop's threshold: the drops are not keeping up with the disk |
  | `briqyard_disk_cache_{drop,look}_microseconds_total` | | time spent dropping, and reading the counters that start a drop, both off every request's path |
  | `process_resident_memory_bytes` | | the daemon's own resident memory |
  | `briqyard_machine_cpu_seconds_total` | `machine`, `namespace`, `name`, `role` (a gateway's) | its cgroup's CPU time |
  | `briqyard_machine_memory_bytes`, `_memory_limit_bytes` | same | its cgroup's memory, its size |
  | `briqyard_machine_disk_used_bytes` | same | its disks, snapshots (retired disks included) and memory snapshots |
  | `briqyard_machine_{internet,ingress}_{in,out}_bytes_total`, `_egress_dropped_packets_total` | same | its traffic |
  | `briqyard_machine_disk_{read,write}_bytes_total`, `_disk_throttled_total` | same | its disks, and the requests its disk limits held back; from Firecracker's metrics, a line a minute |
  | `briqyard_machine_restarts_total` | same | restarts by its policy |
  | `briqyard_machine_state` | same, `state` | 1, one series per machine |
  | `briqyard_machine_boot_seconds` | same | its last start, `starting` to `running` |
  | `briqyard_warm_pool_{desired,max_ready,shortfall,slots,blocked}`, `_reserved_{memory_bytes,cpu_millis,root_disk_bytes,data_disk_bytes}` | namespace, pool, catalog, type, exact numeric size; bounded state/reason | actual warm counts, upper targets and full unclaimed reservations |
  | `briqyard_warm_{memory_bytes,cpu_millis,root_disk_bytes,data_disk_bytes}` | `kind="reserved\|budget\|headroom"` | full recipe charges and configured limits; root headroom is the shared absolute free-space floor; data headroom is zero |
  | `briqyard_warm_{memory_available_bytes,disk_free_bytes,probe_age_seconds,probe_available,probe_valid,accounting_available}` | | cached physical availability, sample age/validity and accounting availability; a scrape runs no probe |
  | `briqyard_copies_total` | `operation="snapshot\|backup\|fork"`, `consistency="filesystem\|synced\|unsynced"` | successful copies by achieved consistency, including explicit unsynced opt-outs |
  | `briqyard_fs_freeze_seconds` | histogram buckets | host-observed freeze acknowledgment through thaw acknowledgment, including failed storage operations |
  | `briqyard_warm_operations_total`, `_operation_seconds_total`, `_operation_last_seconds` | `operation="prepare\|claim"`, `outcome="success\|miss\|failure"` | host prepare-worker and claim-to-host-readiness observations; excludes fleet and public API transport |
  | `briqyard_warm_fill_blocked_total` | bounded `reason` | actual refused refill attempts |

  Counters count from the daemon's start. Alert on `briqyard_host_condition == 1`.
  Warm reservations include creating, paused, failed and unreleased slots; they are not
  resident memory or physical disk use. Counts use current records and cached durable claim
  receipts. Unknown accounting is omitted, with `accounting_available=0`. Probe values and
  durations remain absent until observed. Host readiness does not measure a public API call.
- `briqyard top [--namespace T]`: running machines by CPU, with memory, disk and network rates over
  the last 15 s (`GET /v1/top`; through the fleet, a namespace's host or every host).
- Conditions (ADR 0021): `memory_pressure`, `disk_pressure`, `storage_stalled` (ADR 0046), `kernel_fault` (ADR 0179) and
  `memory_protection` (ADR 0065; true names the unmet host prerequisite or an unsettled startup in
  its message, and the host takes nothing new) in
  `/v1/status` and `briqyard host ls`; each change is a `host_condition` event (`briqyard
  events`), a warning when it turns true. Under disk pressure the daemon removes unused images
  itself (`image_removed` events).
- Logs: one JSON line per event on stderr (journald under systemd): `journalctl -u briqyardd
  -o cat | jq`. Level with `BRIQYARD_LOG=debug` (or any `tracing` filter).
- Suspend timing: opt-in debug stages and offline analysis in [Suspend profiling](SUSPEND-PROFILING.md)
  (ADR 0063); snapshot syncing and stop deadlines are unchanged.
- A machine: `briqyard machine get <id>` (state, why it stopped, its process's exit), `briqyard
  machine logs <id>` (the program's output; `--view runtime` the kernel's, the init's and Firecracker's; `--limit N` lines per page, the newest by default; `--before`/`--after` take the cursors printed on stderr; `-f` streams each new line until the machine is destroyed).
  `briqyard machine ls -l app=web -l tier` selects by labels (its `metadata`; `run -l K=V` sets them).
- Quotas (ADR 0025): `briqyard namespace quota <namespace>` shows a namespace's limits and use;
  `--machines N --memory-mb N --vcpus N --disk-gb N` puts exactly those (the control plane sets
  them). `version` in the answer is what `--if-match <version>` compares: the write lands only on that
  version (409 with the quota as it is when it moved, 404 and nothing made for a namespace that does not
  exist; ADR 0161). The CLI sends it to `PUT /v1/namespaces/<id>/quota/at/<version>` (the fleet's ingress
  serves it too), and an ingress or host that lacks that route is `capability_unsupported` with nothing
  written (a redirect is never followed, and a 404 or 405 whose body says JSON and is no API error is not "unsupported": 502, retry); a plain `PUT .../quota` that carries an `If-Match` is 400, the version being in the path. 503 `quota_unsynced`: the revision's directory sync failed (or the startup one did), so no
  answer about that namespace's quota is certified: retry. After a namespace move whose records could not be written (a disk fault, logged), both names answer the same until the daemon restarts, which is the only thing that settles which one holds the quota: restart it as the Upgrade section says, not by hand. Neither name can be made again or deleted before then (503). The CLI follows no redirect for any command: a 3xx is an error. A refusal is a `quota_exceeded` warning in `briqyard events --namespace <namespace>`.
  `briqyard events --reason a,b` keeps those reasons; `--host <id>` through a fleet reads one host.
- A shell in a machine (ADR 0029): `briqyard machine exec -it <id> -- sh`; `-i` alone for a pipe.
  Each session is a `session_opened` event (`briqyard events --machine <id>`) and an `exec
  session ended` log line with its code and length. A machine with a session open does not go
  to sleep; a client silent for 90 s is dropped and its command ended.
- Files (ADR 0061): `briqyard machine put <id> local/path /guest/path` and
  `briqyard machine get-file <id> /guest/path > local/path` stream raw bytes, at most 1 GiB.
  HTTP is `GET/PUT /v1/machines/{id}/files/content?path=<encoded-absolute-path>`; PUT accepts
  optional `Content-Length` and `mode=0644`; absent mode preserves regular file permissions
  (new files default to `0644`). A successful PUT returns JSON `{size, sha256}` from the guest. Uploads atomically replace the destination;
  interrupted uploads keep the old file. Parent symlinks are refused; use the resolved
  directory path. GET refuses symlinks and special files. The machine must be running and
  stays in use during the transfer. Bounds: 16 per daemon, four per guest, 60 s idle,
  900 s total. An old init is refused with its version: an image change rebuilds the root
  disk with the current init. The JSON `/files` API remains available.
  The CLI probes `/files/capabilities` first: a live `file_stream_v1` flag, not a version
  comparison. An older guest retains one JSON operation up to 1 MiB with legacy mode,
  symlink and partial-write semantics; its checksum is unverified. Upload and response
  buffers are bounded in the client. An old JSON GET can still allocate the whole file
  inside the old guest before encoding fails. Capability errors propagate without fallback.
- `briqyard machine stats <id>`: CPU time, memory and disk it uses now, from its cgroup and its
  datasets. `briqyard machine set-sleep <id> 3h|never` changes the window without a restart.
- What a machine runs (ADR 0024): `briqyard machine set <id> --image … --memory … -e K=V -- cmd…`
  is `pending` (in `get`, `describe`, the `PENDING` column) until its next start; `briqyard
  machine restart <id>` applies it now. A new image is pulled at that start and the root disk
  made again from it; the data volume stays. `--volume-gb N` grows the volume (ADR 0040): the
  disk at once, its filesystem at the next start (cold); never smaller.
- `briqyard usage --from <hour> --to <hour> [--namespace T] [--json]`: what each machine used
  per hour (ADR 0017); `nft list set inet briqyard internet_out` shows the raw counters.
- Namespace peers with a gateway (ADR 0064): `briqyard machine set-egress <id> via:gateway+siblings`.
  This opts into trusting current peers of the namespace. `via:gateway` restores strict access,
  including blocking established peer traffic. Check `egress_siblings_v1` on `/v1/status` and
  the selected host before an API opt-in; absent means unsupported. The CLI checks the server,
  and the fleet checks each host. A restore with omitted egress also requires capability,
  because its sealed backup may inherit sibling access; provide an explicit egress to restore
  on a legacy host. `conntrack` is a required host package; install the versioned
  bootstrap prerequisites before upgrading an existing host. Do not clear the host's whole
  connection table: the daemon clears only an address at ownership transitions. Warm resume,
  stop/start and adoption retain the owner's existing flows.

- Egress limits (ADR 0018): `briqyard machine get <id>` shows `limits` and `egress_drops`;
  `briqyard machine set-limits <id> --conn-per-min 0` lifts a rate at once. Raw:
  `nft list set inet briqyard dropped_port` (also `dropped_rate`, `dropped_bandwidth`).
- Disk limits (ADR 0030): `briqyard machine get <id>` shows `disk_limits` in force (the `DISK`
  column); `briqyard machine set-disk-limits <id> --disk-bw 0` lifts one on a running machine at
  once. A machine at its limit grows `briqyard_machine_disk_throttled_total`.

## When something is off

| Symptom | Look at |
|---|---|
| A machine stays `creating` | Its image is being pulled (ADR 0048): `briqyard events --machine <id>` shows `pulling`; the host's `image_pulled` ends it. Pulls of four images run at once, the rest wait their turn; a registry silent for 15 minutes fails the pull |
| A machine is `error (pull_failed)` | Its image could not be pulled: the reference, the registry's credentials (`registries:`), the registry or its mirror, an address that is not public ([ADR 0201](adr/0201-pulls-connect-to-public-addresses.md)), or an image over a pull's bounds (its size against `root_disk_gb`, 512 layers, 30 minutes: [ADR 0200](adr/0200-bounded-image-pulls.md)). `error` says which; nothing is tried again: destroy it and create again |
| A machine is `error (create_failed)` | Its disks could not be made (`zfs` in `error` and the log, at `error`), its create's start was refused (its quota, its `via`), or the daemon restarted during a fork's or a restore's create (one from an image is taken up again). No disks: destroy it and create again |
| A start or a create's `/wait` answers 409 `boot_failed` | The image's fault: the machine is kept in `state: error`, `error` holds the init's reason (`start "/run.sh": …`) or else the last console lines. `briqyard machine logs --view runtime`, then destroy it |
| A start after `machine set --image` answers 409 `boot_failed`, `error: image …` | The new image could not be pulled or built; the change is still `pending`. `machine set` another image (or the one it runs, which drops the change) and start again |
| A start after `machine set --memory` answers 503 `capacity` | The host has no room for the new size; the change is still `pending`. Through a fleet, the namespace stays on its host: move it (backups, `namespace unpin`, restores) |
| A machine is `stopped (host)` | The daemon stopped it: its stop, or a crashed daemon's leftover. The next start boots it again unless its sleep window had run out; else the next use wakes it |
| `upgrade to … failed` in a host's note, the host `draining` | The step and the reason are in the note: SSH (the key, the pinned host key), the script's last lines, no heartbeat from the new version (`journalctl -u briqyardd` on the host), or a start that stopped machines it could not take over (`briqyard events --machine …`). Fix, then `briqyard host undrain` |
| `the host now runs …, newer than this fleet` | Upgrade the fleet, then `host undrain` the host |
| A machine stays `destroying` | Its disks could not be destroyed (`zfs destroy` in the log), or, its disks gone, the backup store did not list its backups within 30 s (`resume destroy`); the daemon tries again every 15 s |
| `record of a destroyed machine, written back after its destroy: removed` (`warn` at start) | A daemon up to v0.1.2 could write a destroyed machine's record back (a call that waited on the machine during its destroy); the next start destroyed it again. A `destroying` record whose address another machine holds is now deleted at start, nothing else done; another one is finished as a destroy, its holder made from what the backup store lists (30 s at most, else tried again) |
| A machine slows during heavy buffered disk writes | Its VMM may be under `memory.high` reclaim and writeback throttling (ADR 0160): read the leaf's `memory.high` and `high` count in `memory.events.local`. This is back-pressure, not a hard-limit OOM; compare write throughput and check for `vmm_oom_killed` separately |
| The process exits at once (`stopped`, `exit.code`) | `briqyard machine logs`: the image's own output. `restart.policy: on-failure` tries three times, 10 s, 20 s, 40 s apart (`restarting_at`); `crash_loop` events from the third |
| `/wait` answers 409 `not_ready`, or the ingress 502 after a wait | The program runs but its readiness or startup probe does not pass: `briqyard machine describe` shows each probe's last result. A TCP or HTTP probe needs the program on the machine's address, not only `127.0.0.1` |
| `startup_failed` then `error` | The startup probe did not pass within `failure_threshold` × `period_sec` of a start: the boot failed, as `boot_failed` does. On a restart it is a crash instead, restarted by the policy |
| `the guest did not come up` | The kernel booted but the init did not answer on vsock within `boot_timeout_sec`: `machine logs --view runtime`, then the kernel (`kernel`) and init (`init`) paths |
| `no host has room` (fleet) | `briqyard host ls`: fill, free memory, free disk, conditions, and per region what ran out (`UNSCHEDULABLE`, ADR 0042). `used` counts the creates placement sent that the host does not count yet (ADR 0044, ADR 0214) |
| `no host in region … has room` (fleet) | No ready host of that region under the ceiling: `briqyard host ls`, the `REGION` column; add one there |
| `namespace … is in region …, not …` (fleet, 400) | The namespace lives on a host of another region. A team that changes region moves: backups, destroy, `namespace unpin`, restores with the new region |
| 403 `quota` | The namespace is at a limit of its quota: `briqyard namespace quota <namespace>` shows the limit and the use |
| `host h_… is under disk_pressure` (fleet, 503 `capacity`) | The namespace's host takes nothing new until the condition clears. Disk: `zfs list -o space byard`; unused images go by themselves, then backups and destroys of what is left. Memory: stop machines, or move the namespace (below) |
| `host h_… is down` (fleet, 503) | The host missed its heartbeats for `placement.down_after_sec`: its machines answer again once it is back. `briqyard host ls`, then the host's `journalctl -u briqyardd` |
| `host h_…: no answer within … s` (fleet, 502 `host_unreachable`) | The host accepted the call and stayed silent past what that call is given (ADR 0169): 30 s for a read, a wait's own deadline plus 60 s (a create or an exec has no such bound: a host whose connection is gone fails them in 10 to 15 s with another `host_unreachable`). Its connection is gone or the daemon is stuck: `briqyard host ls`, then the host. The fleet treats it as a suspect: new namespaces go to another host of the region until it answers (`briqyard_fleet_host_suspect_transitions_total`, `host suspect state` in the log), and it is never refused for that alone. `placement.suspect_read_ms` (default 1000, at most 5000) is what the read of the host a new namespace lands on is given, and the bound of the probe that reads every host each `placement.probe_ms` (default 1000; 0: off; ADR 0173): a silent host is a suspect within about 2 s. A namespace whose first create was sent to such a host can be taken off it: [vacate](FLEET-OPERATIONS.md#vacating-a-fresh-namespace-from-a-host-the-fleet-cannot-reach) |
| `busy` in an admission's `regions` (fleet) | The region was passed over for its queue of boots (ADR 0130): the request set `spill_when_busy`, and the host the pick chose there was `placement.spill_waves` (default 2) or more waves deep, a wave being `boots_at_once` boots queued. `depth` is the waves seen. A fresh read of that region's hosts (`placement.busy_read_ms`, default 300, at most 1000) confirms it before the answer. `briqyard_fleet_placement_spills_total{from,to}` counts the spills; `spill_waves: 0` turns the walk off |
| `regions_full` / `region_unconfirmed` (fleet, 503 `capacity`) | A placement admission (ADR 0128) found every region walked full, or stopped at a region with a down, stale or upgrading host. The answer's `regions` says which. `placement.admission_hold_sec` (default 240) is how long an admission holds capacity before the heartbeat gives it back; see FLEET-OPERATIONS.md, "Placement admission across regions" |
| `fleet heartbeat refused` in a host's log | `unknown_host`: the fleet has no record at the host's `fleet.advertise` address (list it under `hosts:`). `unauthorized`: the host's `token` is not the one the fleet holds for it. `tls_mismatch`: its certificate is not the pinned one, or none is pinned (set `tls_fingerprint`); a host just added gets this until its bootstrap has pinned it |
| `host …: … is not the pinned …` (fleet, 502 `host_unreachable`) | The host presents another certificate than its record's `tls_fingerprint`: reinstalled (pin the new one), or not the host |
| `write registry …` (fleet, 500 `registry`) | The fleet's `state_dir` is full or not writable; nothing is recorded until it is |
| `provisioner.bootstrap is read as bootstrap:` (fleet, `warn` at start), a `provisioner.…` error (the fleet does not start) | A v0.1.1 configuration: move `provisioner.bootstrap` to a top-level `bootstrap:` and delete `provisioner:` with all else under it (ADR 0042). A `dry-run` host left by an older fleet: `briqyard host rm <id>` |
| `registry backup` (fleet, `error`), 503 `backup` on `/v1/hosts/key` | The registry could not be written to `backup.store`: credentials, endpoint, the bucket. A `400 BadRequest` on `fleet/registry.json.age` of a versioned bucket is its object at the store's limit of versions (1,000 on some): remove the old versions, and give `fleet/` a lifecycle rule that expires non-current ones (the runbook). Hosts whose key the store holds are served; new keys wait for the store |
| `read the registry …` (the fleet does not start) | `registry.json` does not parse: restore the file (fields a fleet does not know are kept, not refused). Never remove it: every host's pool key is in it (ADR 0026) |
| `bootstrap attempt N: … host key …` in a host's note | The server's SSH key is not the one pinned in `<state_dir>/known_hosts`: reinstalled, remove its line; not reinstalled, do not connect |
| `bootstrap attempt N: … is in use (mounted at …)`, `… holds ext4` | `pool_device` names something in use: the OS's disks are named whole (their free space is taken), never the OS's partitions; a disk meant for the pool is wiped by you (`wipefs -a`) |
| `… has under 10 GB free` | The install filled the disk: reinstall with the layout of "First OVH host", step 2 |
| `no interface has 10.42.…: set PRIVATE_INTERFACE`, `… did not come up` | `private_interface` is not this server's vRack interface (`ip -br link`, the MAC the manager shows as Private), or the server is not in the vRack yet |
| `release … has no …`, `digest differs from the release's SHA256SUMS` | `release` names a tag without this architecture's files, or the token cannot read the repository |
| An endpoint connects but the service refuses | The machine was waking: clients retry, as connection pools do. Postgres accepts TCP before it is ready |
| `dataset is busy` | A zvol a Firecracker just released; the daemon retries for ten seconds |
| `kernel_fault` (a host condition) | The kernel's taint flags (`cat /proc/sys/kernel/tainted`) have an oops (128), a machine check (16) or a bad page (32) since boot; the fleet places nothing new on the host. The flags clear only at a reboot: read `dmesg` and `journalctl -k -b` for the first `Oops`, `Hardware Error` or `EDAC` line, drain the host, reboot it, and keep the log. Machines already on it keep running until the drain |
| `storage_stalled` (a host condition) | A `zfs` command has run for over a minute, or a `send` or `receive` has not moved for one (ADR 0203); the fleet places nothing new on the host. If `/proc/$(pgrep z_zvol)/stack` shows `zvol_remove_minors_impl`, a removed zvol's device is still open: find the `/dev/zdN` that `/usr/lib/udev/zvol_id` cannot name among the processes' open files (`ls -l /proc/*/fd`) and kill its holder (ADR 0046) |
| `zvol device of byard/m/…: … after 15 s` | The disk's link never named its device, even after the change events the daemon sent: `udevadm settle`, `ls -l /dev/zvol/byard/m/<id>/`, `/usr/lib/udev/zvol_id /dev/zdN`, and `journalctl -u systemd-udevd` for `Failed to process device` |
| A machine with `sleep` set never sleeps | A session is open on it (`session_opened` without its `exec session ended` line): it is in use until its client leaves |
| `-t needs a terminal on stdin` | `machine exec -t` from a script or a pipe: use `-i` alone |
| `host call refused: not from the host's address` (fleet), `unknown_host` `…'s calls come from …` | The host's heartbeat or key request reached the fleet from another address than its `url` (NAT, another route): list the host by the address it calls from. Behind a local proxy (`tls: off`, loopback `listen`): the proxy must set `X-Forwarded-For` |
| `pool locked: its key could not be loaded` | The daemon waits for the pool's key (ADR 0026), `err` says why: the fleet unreachable or refusing (`unknown_host`, `unauthorized`: as for a heartbeat), the key file missing, `Incorrect key provided` (the fleet's registry lost or restored from before the host: the pool cannot be read with another key) |
| `pool … is not encrypted` | A pool made before ADR 0026 or by hand: move what it holds, destroy it, run the bootstrap again |
| `… holds files and byard/… is not mounted there` | The daemon's directories hold files on `/` (a host from before ADR 0026): stop the daemon, move the contents onto the dataset (mount it elsewhere, copy, empty the directory) |
| A jail refuses to start | `machine logs --view runtime` (`<run>/<machine>/console.log`) holds the jailer's own messages |
| A host's URLs, TCP endpoints and API hang with no error, the machines run | Their listeners are the daemon's: a hung daemon leaves connections queued in the kernel. See [A hung daemon](#a-hung-daemon) |

### A hung daemon

`journalctl -u briqyardd`, then try the hand-over. It keeps the listeners and writes last uses and usage, but needs a daemon that still responds:

```bash
sudo systemctl kill --kill-whom=main -s SIGUSR2 briqyardd
```

A hand-over takes a few seconds, at most about 65 s, then the new daemon starts, which may wait up to 60 s more for VMMs that are exiting (ADR 0189). Wait 150 s for `serving again` in the journal. `handover refused; daemon remains serving` means the daemon is up: read the reason first. Neither line:

```bash
sudo systemctl kill --kill-whom=main -s KILL briqyardd
```

The unit starts a new daemon, which adopts the machines. Connections in flight are lost, and so are the last uses and usage the daemon had not written. A running exec ends with its connection unless it detached (ADR 0029).

Avoid `systemctl restart` and `stop`: a daemon that still responds suspends every machine, and `stop` also releases the listeners and leaves the daemon down. Never `systemctl kill` without `--kill-whom=main`: `KillMode=process` keeps the Firecracker processes in the unit's cgroup, so the signal would reach them too.

### Test a hung daemon

Freeze it with `SIGSTOP`. Schedule the `SIGCONT` first, so a lost SSH session cannot leave it frozen:

```bash
sudo systemd-run --on-active=4min systemctl kill --kill-whom=main -s CONT briqyardd
sudo systemctl kill --kill-whom=main -s STOP briqyardd
```

During the freeze:

- Nothing restarts the daemon: the unit has no watchdog.
- After `placement.down_after_sec` the fleet reports the host `down` and answers 503 for its machines.
- The "Not answering" alert fires after 2 minutes. Warn whoever receives it.
- Requests and exec streams stall.
- Uses are not recorded, so after `SIGCONT` a machine with a short sleep window can suspend (read in the code, not run).

To kill one machine's VM during the test, list its processes by cgroup (jailed hosts), then `sudo kill -KILL <pid>`:

```bash
sudo cat /sys/fs/cgroup/firecracker/m-<id>/cgroup.procs   # m_abc123 is m-abc123
```

## A fleet

See [Fleet operations](FLEET-OPERATIONS.md) for the fleet runbook.

### The fleet in Docker (ADR 0060)

See [the fleet runbook](FLEET-OPERATIONS.md#the-fleet-in-docker-adr-0060).

### The registry's backup (ADR 0032)

See [the fleet runbook](FLEET-OPERATIONS.md#the-registrys-backup-adr-0032).

The fleet's `/metrics` always includes these seven families (prefix
`briqyard_fleet_registry_backup_`), twelve samples total (ADR 0082, ADR 0151):

| Suffix | Type and meaning |
|---|---|
| `configured` | Gauge, 0 or 1: an instance is configured, not necessarily reachable |
| `publication_observed` | Gauge, 0 or 1: this process observed a full two-object ACK; NaN if its cache is unavailable |
| `last_ack_timestamp_seconds` | Gauge, Unix receipt seconds; NaN when absent or unavailable; neither data age nor remote commit time |
| `caller_outcomes_total{outcome}` | Counter, fixed `acknowledged`, `unchanged`, `failed`, `canceled`: settled caller results, not upload counts |
| `latest_puts_total`, `latest_put_bytes_total` | Counters: acknowledged writes of `fleet/registry.json.age` since the process started, and their sealed bytes. Each write is a version in a versioned bucket; the fleet's key cannot list them, so these are the measure, not the bucket's count |
| `last_ack_current_durable_match{state}` | Gauge, one-hot `match`, `mismatch`, `unknown`: comparison with the valid cached durable-file digest |

Disabled and newly started instances report no observed ACK, NaN time, zero counters and
unknown comparison. Existing files or objects imply no startup ACK. Failed or canceled
callers can still have a worker commit a later ACK; their counters remain unchanged. Wall
clock receipt time can regress. Independent counter reads do not form an atomic snapshot.

Heartbeat telemetry alone is published at most hourly, so a mismatch can last that long.
Match requires both cached digests and a valid durable observation. Save failure or panic
invalidates comparison, including directory-sync failure after rename. An unchanged save
cannot restore validity; a later changed successful save can. Busy or unavailable caches give
unknown, while a readable historical ACK remains visible during publication or a busy save.
The observation path uses bounded try-locks without I/O or retries; the handler retains its
other existing locks. Scraping does not change observations.

The comparison assumes exclusive registry-file ownership. External edits are invisible;
offline restore requires the process stopped. Mismatch gives no direction or loss claim.
These process-local observations establish neither current store coverage nor recovery
assurance, custody, RPO or additional durability guarantees.

### Capacity signals (ADR 0042)

See [the fleet runbook](FLEET-OPERATIONS.md#capacity-signals-adr-0042).

### Adding and removing hosts

See [the fleet runbook](FLEET-OPERATIONS.md#adding-and-removing-hosts).

### Moving a machine to another namespace

See [the fleet runbook](FLEET-OPERATIONS.md#moving-a-machine-to-another-namespace).

### Moving a namespace

See [the fleet runbook](FLEET-OPERATIONS.md#moving-a-namespace).

## Monitoring (ADR 0054)

Optional: Prometheus and Grafana on the fleet's server, both on loopback, Grafana served by
your reverse proxy. Prometheus asks the fleet for its targets (`GET /v1/metrics/targets`: the
fleet's `/metrics` and every host that may run a daemon) and scrapes each host through the
fleet (`GET /v1/hosts/{id}/metrics`, over the host's pinned TLS with its token). Hosts added or
retired come and go within 30 s; nothing to edit.

```bash
ssh root@<public ip> mkdir -p /root/briqyard && scp -r hack root@<public ip>:/root/briqyard/   # the script, hack/monitoring
ssh root@<public ip>
install -m 0600 /dev/null /root/grafana-password && nano /root/grafana-password   # one line
GRAFANA_URL=https://grafana.example.com bash /root/briqyard/hack/install-monitoring.sh < /root/grafana-password
rm /root/grafana-password
```

| Setting | Default | |
|---|---|---|
| `FLEET_URL` | `http://127.0.0.1:7430` | the fleet as Prometheus reaches it; the targets are at that address |
| `FLEET_TOKEN_FILE` | `metrics_token`, else `token`, from `/etc/briqyard/fleet.yaml` | a `0600` file with the token Prometheus presents (kept in `/etc/briqyard-monitoring/fleet-token`, `0600`) |
| `RETENTION` | `90d` | how long Prometheus keeps samples (`/var/lib/briqyard-monitoring/prometheus`; about 20 GB for 10 hosts of 200 machines) |
| `GRAFANA_URL` | `http://127.0.0.1:3000` | where the proxy serves Grafana (its `root_url`; `https://` makes its cookies secure) |
| `GRAFANA_PASSWORD_FILE` | stdin | the admin password, needed the first time; given again, it is changed |
| `PROMETHEUS_LISTEN`, `GRAFANA_LISTEN` | `127.0.0.1:9090`, `127.0.0.1:3000` | loopback only |
| `LARGEST_SLOT_MB` | `16384` | the alert when a region's largest slot is under it: the largest size you offer |

Prometheus and Grafana run as the systemd units `briqyard-prometheus` and `briqyard-grafana`, not as containers.
Monitoring takes about 1.5 GB of disk and 700 MB of memory with a few hosts: Grafana 600 MB, Prometheus
70 MB, growing with series (about 12 per machine). On a server that also runs machines, add the
memory to `capacity.reserved_memory_mb`.

Grafana, signed in as `admin`: the `briqyard` folder, a fleet overview (hosts by state,
machines running, asleep and stopped, room per region, events), a host (its machines, memory
and CPU against capacity, the pool, disks, network, boot times, restarts) and machines and
namespaces (the busiest, each machine's series, crash loops, egress drops, use per namespace). No
anonymous access, no sign-up; the dashboards are the repository's (`hack/monitoring/dashboards`),
read-only in Grafana. Point the reverse proxy at `GRAFANA_LISTEN` only after the first run: Grafana
starts with its default `admin` password, which the script replaces seconds later, on loopback.

The host dashboard's warm section follows the selected host. It shows pool counts by type
and exact size, reservations against operator limits, cached availability and probe age,
blocked reasons and host operation timings. Empty pools and unobserved timings can have no
series. Dashboard history starts with real scrapes and operations after the feature is installed.

**Alerts to Slack**: a webhook in `/etc/briqyard-monitoring/alerting.env` (root's, `0600`,
written with an editor), then the script again:

```bash
install -m 0600 /dev/null /etc/briqyard-monitoring/alerting.env && nano /etc/briqyard-monitoring/alerting.env  # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/…
GRAFANA_URL=https://grafana.example.com bash /root/briqyard/hack/install-monitoring.sh
```

To change the webhook, edit `SLACK_WEBHOOK_URL` (an `https://` URL; the install refuses anything else) and run the script again: it restarts Grafana when the value changed.
To verify delivery without an alert, `python3 hack/monitoring-webhook-check.py` (asks the admin password) compares what Grafana will post to with `alerting.env`, sending nothing; `--send` has Grafana send one test message.

| Alert | When |
|---|---|
| Not answering | a target's `up == 0` for 2 minutes: a host down, or the fleet itself |
| Host condition | a host condition true for a minute (`disk_pressure`, `storage_stalled`…); `memory_pressure` once it has held 15 minutes. Held an hour after it clears |
| Pool over 80 % | for 5 minutes. On a host bootstrapped with `conditions.disk_free_pct: 20` this is also where `disk_pressure` starts, so the host condition alert fires with it |
| Machine in a crash loop | restarted at least twice in 10 minutes by its policy (a first restart can predate the first sample), held 3 minutes after |
| Backup failure observed | a host's `backup_failed` counter grew in 10 minutes, or is positive without a ten-minute baseline; one observed failure is enough. Held 30 minutes after |
| Registry backup not published | `briqyard_fleet_registry_backup_last_ack_timestamp_seconds` is over three hours old or absent for 10 minutes on a fleet with a backup: the fleet's `registry backup` errors say why (store, credentials, the bucket's object limits) |
| Registry backup failing | `briqyard_fleet_registry_backup_caller_outcomes_total{outcome="failed"}` grew by more than 5 in 15 minutes (held 5 minutes): the store refused the writes (credentials, endpoint, the bucket's version limit); the fleet's `registry backup` errors say why |
| Registry backup writing too fast | `briqyard_fleet_registry_backup_latest_puts_total` grew over 400 or `..._put_bytes_total` over 512 MiB in a day (normal: about 144 writes; the bytes follow the last day's creates) for 30 minutes: the object's versions are filling toward the store's limit; see the `registry backup` row above. It does not see whether old versions expire ([ADR 0210](adr/0210-registry-backup-bytes.md)) |
| Creates refused: no room | `briqyard_fleet_unschedulable_total{resource=~"memory\|cpu\|disk"}` grew (the fleet's refusal, or a pinned namespace's full host; not a try the caller said it would send again, ADR 0191, 0207) in the last 10 minutes, for 15 minutes; held an hour after: check regional capacity and host compatibility |
| Creates refused with room to spare | 5 or more memory refusals in 5 minutes while the region's largest slot is still `LARGEST_SLOT_MB` or more (no region asked: any region's); held an hour after: check what the fleet holds reserved, and hosts a namespace is pinned to |
| Creates refused: host under pressure | `{resource="pressure"}` grew in the last 10 minutes, for 15 minutes; held an hour after: free the namespace's host |
| Largest slot too small | a region's largest memory slot under `LARGEST_SLOT_MB` for an hour; held an hour after |
| Region memory over 35 % | warning: a region's `briqyard_memory_mb{kind="used"}` over its `kind="capacity"`, summed over its hosts, above 0.35 for 10 minutes: about where a two-host region's runtime roll starts being refused (ADR 0158) |
| Region memory over 60 % | critical: the same ratio above 0.6 for 10 minutes: more than the other host of a two-host region holds at the fill ceiling |
| Host memory low | a host's `briqyard_warm_memory_available_bytes` (MemAvailable, from a probe under 60 s old) below 8 GiB for 5 minutes: real memory, which committed memory does not show (ADR 0199). Stop or move machines off the host |
| RAID array degraded, Pool not online | an md array or the pool is not whole for 2 minutes (ADR 0209): replace the disk |
| Root disk over 80 %, over 90 % | the root filesystem, as `df` counts it, for 15 and 5 minutes |
| NVMe wear over 80 %, media errors, critical warning | a drive's own health log: 80 % of its rated endurance used, an unrecovered media error in a day, or any critical warning for 15 minutes |
| Disk health unreadable, no longer reported | a source could not be read for 15 minutes, or a host that answers stopped reporting one it reported in the last 7 days. A host whose daemon never reported it stays silent |

**Creates refused: no room** covers memory, CPU time and disk placement refusals.
CPU refusals also include hosts that do not report CPU-time capacity. Upgrade such a
host before retrying; adding a different host does not fix a namespace or fork bound
to it. For an unbound placement with exhausted capacity, add capacity in its region.
It needs counter samples before and after the refusal; a first positive sample alone
does not establish an increase. A firing or resolved rule is not proof that its
notification reached the operator; check delivery separately.

For **Backup failure observed**, inspect the host's backup events and store availability.
Coverage is daemon machine-backup failure events; registry publication and generation
coverage need separate signals.
The alert carries only the host, never backup IDs, object keys or event errors. A first
positive observation can reflect an older failure after a scrape gap. Counter decreases
observed within the window are handled by `increase()`; failures between scrapes or across
an unobserved reset can be missed. Event series are absent before their first event, so
an empty query leaves this failure-only alert Normal. That does not establish backup
health or schedule coverage. Query errors remain Error; a missing host among other
results follows Grafana's missing-series handling. Neither missing data, a reset nor a
cleared alert proves success. The separate **Not answering** rule covers failed scrapes.
This ten-minute event signal establishes no backup freshness, recovery or RPO; verify a
successful backup and restore independently.

**The proxy**, beside the fleet's site (step 6 of First OVH host), with a DNS record for the
name:

```
grafana.example.com {
	reverse_proxy 127.0.0.1:3000
}
```

**Upgrade**: a release of briqyard that pins newer Prometheus or Grafana versions, or changes
the dashboards: the script again, from that release's `hack/`. It installs what changed and
restarts only what needs it; samples, the password and Grafana's database stay. Give it the
same settings each time: they are read from the environment, never remembered. **Check**:
`PROMETHEUS_URL=http://127.0.0.1:9090 BRIQYARD_TOKEN=… bash hack/monitoring-check.sh` (with
`GRAFANA_URL=http://127.0.0.1:3000 GRAFANA_PASSWORD_FILE=…`, every panel's queries).
**Undo**: `systemctl disable --now briqyard-grafana briqyard-prometheus`, then
`rm -rf /opt/briqyard-monitoring /etc/briqyard-monitoring /var/lib/briqyard-monitoring
/etc/systemd/system/briqyard-{grafana,prometheus}.service` and `userdel` both users.

## First OVH host

One server: the host, the fleet and an edge on it (a reverse proxy in front of the fleet and
the endpoints, ADR 0028). The API and the endpoints on the vRack; the public interface takes
SSH, 80, 443 and the edge's TCP listener ports; the fleet behind the edge. The values below
(`10.42.0.0/16`, `10.42.0.11`, `enp3s0f1`, `gra`, `fleet.example.com`) are examples: write
yours.

**1. Order** (OVH manager, Bare Metal Cloud, Dedicated servers):

| | |
|---|---|
| Range | Rise or Advance: KVM on every dedicated server; the vRack on these (not on Kimsufi or So you Start) |
| Memory | 64 GB or more: machines get memory − 3 GB (the host and the edge) − the ZFS cache's cap (10 %) |
| Disks | 2 × NVMe of one size |
| Options | the vRack (private bandwidth) |
| OS | Ubuntu Server 26.04 LTS (what every suite runs on) |

**2. Install layout** (Install, "Customise the partition configuration"), on both disks:

| Mount | File system | RAID | Size |
|---|---|---|---|
| `/boot` | ext4 | 1 | 1 GiB |
| `/` | ext4 | 1 | 100 GiB |
| swap | removed | | |

No partition fills the disks: the rest of each NVMe stays free for the pool. Add your SSH key
and, from the second server on, the fleet's (`/etc/briqyard/fleet_ssh_key.pub` on its server).
After the install, `sgdisk -p /dev/nvme0n1` ends with the free space (`Total free space is …`).
On a UEFI server (`ls /sys/firmware/efi` lists something), `findmnt /boot/efi` must show the
EFI partition OVH adds on its own; none there: reinstall before going on.
If the manager makes the last partition fill the disk, reinstall through the API console
(`POST /dedicated/server/{serviceName}/reinstall`) with `operatingSystem: ubuntu2604-server_64`,
your key as `customizations.sshKey`, and `storage: [{partitioning: {layout: [{mountPoint:
"/boot", fileSystem: ext4, raidLevel: 1, size: 1024}, {mountPoint: "/", fileSystem: ext4,
raidLevel: 1, size: 102400}]}}]`.

Then, on the server, what the suites ran on:

```bash
grep VERSION= /etc/os-release; uname -r     # 26.04, kernel 7.0
modprobe zfs && zfs version                 # 2.4
ls /dev/kvm && stat -fc %T /sys/fs/cgroup   # cgroup2fs
swapon --show                               # nothing
```

**3. The vRack**: Network, vRack private network, add the server. Its private interface is
the one whose MAC the manager shows as Private (server, Network interfaces): `ip -br link |
grep -i <mac>` names it. Pick the range (`10.42.0.0/16`) and the server's address in it.

**4. The fleet, on this server**, on loopback with `tls: off`: the edge serves its name
(step 6). The fleet checks a pool key request by the caller's address (ADR 0026), which on a
loopback listener it reads from the edge's `X-Forwarded-For`. The
repository is private, so the binaries come from your Mac:

```bash
gh release download v0.1.8 -R briq-cloud/briqyard -p 'briqyard*-linux-x86_64' -p SHA256SUMS-x86_64 -D /tmp/byard
(cd /tmp/byard && shasum -a 256 -c SHA256SUMS-x86_64)
scp /tmp/byard/briqyard-fleet-linux-x86_64 root@<public ip>:/usr/local/bin/briqyard-fleet
scp /tmp/byard/briqyard-linux-x86_64 root@<public ip>:/usr/local/bin/briqyard
scp hack/briqyard-fleet.service root@<public ip>:/etc/systemd/system/
ssh root@<public ip>
chmod 0755 /usr/local/bin/briqyard /usr/local/bin/briqyard-fleet && mkdir -p /etc/briqyard
ssh-keygen -q -t ed25519 -N '' -f /etc/briqyard/fleet_ssh_key && cat /etc/briqyard/fleet_ssh_key.pub >> /root/.ssh/authorized_keys
install -m 0600 /dev/null /etc/briqyard/fleet.env && nano /etc/briqyard/fleet.env   # BRIQYARD_RELEASE_TOKEN=…
install -m 0600 /dev/null /etc/briqyard/fleet.yaml && nano /etc/briqyard/fleet.yaml # below
systemctl daemon-reload && systemctl enable --now briqyard-fleet
```

The release token is a fine-grained GitHub token, read-only on `briq-cloud/briqyard`'s
contents, expiring in 30 days: written with an editor, never with `echo` (it would stay in the
shell's history).

`/etc/briqyard/fleet.yaml`:

```yaml
listen: 127.0.0.1:7430                     # loopback, plain HTTP: the edge terminates TLS
tls: off
token: <openssl rand -hex 24: what the control plane and the CLI present>
state_dir: /var/lib/briqyard-fleet
bootstrap:
  enabled: true
  ssh_key: /etc/briqyard/fleet_ssh_key
  release: https://github.com/briq-cloud/briqyard/releases/download/v0.1.8
  pool_device: /dev/nvme0n1,/dev/nvme1n1
  fleet_url: https://fleet.example.com
  fleet_address: 10.42.0.11                # this server on the vRack: hosts reach fleet_url here
  private_network: 10.42.0.0/16
  private_interface: enp3s0f1
  allowed_clients: [10.42.0.0/16]
  # Hosts without an edge open nothing more than SSH; the edge's host says its own (step 5).
  public_tcp_ports: []
```

v0.1.1 reads these settings only as `provisioner: { kind: static, bootstrap: … }`; later
releases read `bootstrap:`, and the old place for one release with a warning (ADR 0042).

The fleet's state (`/var/lib/briqyard-fleet`: the registry with every host's token and pool
key, the pinned SSH keys) is on this server alone: give the fleet a `backup:` ("The registry's
backup") before the first host, since a registry lost is every host's pool unreadable.

**5. Add the server to the fleet**, on the server (the fleet has no public name yet), once its
kernel has ZFS and KVM, and once cloud-init leaves `/etc/hosts` alone: with
`manage_etc_hosts: true` it rewrites the file at every boot, the fleet's line goes, and after a
reboot the host's key request leaves by the public address and is refused (the pool stays
locked). On every vRack server:

```bash
modprobe zfs && ls /dev/kvm
grep -rs manage_etc_hosts /etc/cloud/   # nothing, or false; else:
echo 'manage_etc_hosts: false' > /etc/cloud/cloud.cfg.d/99-briqyard-hosts.cfg
export BRIQYARD_URL=http://127.0.0.1:7430 BRIQYARD_TOKEN=$(sed -n 's/^token: *//p' /etc/briqyard/fleet.yaml)
briqyard host add <public ip> --address 10.42.0.11 --region gra \
  --public-tcp-ports 80,443,5432,3306,6379,27017,5671,7687,6334
briqyard host ls     # the note: what the last attempt did
```

Steps 5 and 6 interleave on this first server: the fleet is served by the edge, and the edge
goes on after briqyard's firewall. Within two minutes, the first attempt puts the vRack address
on its interface, writes the firewall (SSH and the ports above) and `fleet.example.com` at
`10.42.0.11` in `/etc/hosts`, then fails at the pool's key (`no key for the pool`): nothing
serves the fleet's name yet. Do step 6; the next attempt, two minutes later, gets the key,
makes the pool and installs, and the note says the SSH key pinned (`SHA256:…`: compare it with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then the API certificate. Every attempt
is in the note; the host is `failed` after `max_attempts` (90, three hours). The host turns
`ready` at its first heartbeat.

The ports are the edge's (HTTP, HTTPS, its TCP listeners): its public interface takes them, and
its machines reach them at its address (`network.host_ports`). They stay on the host's record
(`host ls`: `public tcp:`), so a later bootstrap of it, or another host added, changes nothing
for the other. Putting the vRack address on its interface runs `netplan apply`, which renews
the public interface's DHCP lease too: a second's pause, SSH sessions survive.

**6. The edge**, once the first attempt wrote the firewall (`nft list table inet
briqyard_host`). It must:

- write no firewall of its own: briqyard's (`/etc/briqyard/firewall.nft`) opens its ports, and
  a second table would drop what this one lets in (the vRack, the machines' DNS);
- keep Docker off the rules, when it runs in Docker (`/etc/docker/daemon.json`: `"iptables":
  false, "ip6tables": false, "bridge": "none"`, before Docker is installed): Docker started
  before the daemon sets the forward policy to drop, and machines lose the internet;
- serve the fleet's name on every address, the vRack's included (that is where hosts reach it),
  to `127.0.0.1:7430`, responses streamed (a watch, logs followed), the caller's address in
  `X-Forwarded-For`. With Caddy:

```
fleet.example.com {
	reverse_proxy 127.0.0.1:7430 {
		flush_interval -1
	}
}
```

Then a DNS record for the fleet's name (`A fleet.example.com <public ip>`): the certificate's
HTTP-01 challenge and outside callers come that way; hosts, by `/etc/hosts`, over the vRack.
Once the host is `bootstrapped` or `ready` (`host ls`), keep 3 GB of memory for the host and the edge
(`capacity.reserved_memory_mb`, 2048 by default; in the dev VM the idle edge took 29 MiB,
Docker and containerd 555 MB with their page cache). Not before: a configuration there before
the bootstrap's makes it an upgrade.

```bash
grep -q '^capacity:' /etc/briqyard/config.yaml || printf 'capacity:\n  reserved_memory_mb: 3072\n' >> /etc/briqyard/config.yaml
systemctl restart briqyardd                            # no machine runs yet; later, a hand-over
export BRIQYARD_URL=https://fleet.example.com BRIQYARD_TOKEN=<the fleet's token>
briqyard host ls                                       # ready
```

**7. Smoke checks:**

```bash
ssh root@<public ip> briqyard doctor                   # every line ok
ssh root@<public ip> zpool status byard                # mirror-0, both partitions ONLINE
ssh root@<public ip> zfs get -H encryption,keystatus byard  # aes-256-gcm, available
ssh root@<public ip> nft list tables                   # briqyard_host and briqyard's two: none of the edge's or Docker's
ssh root@<public ip> nft list table inet briqyard_host # tcp 22, 80, 443 and the listeners', then drop
nc -vz -w 3 <public ip> 7420                            # from the Mac: times out
scp hack/e2e.sh root@<public ip>:/root/ && ssh root@<public ip> 'apt-get install -y bc postgresql-client'
ssh root@<public ip> 'export BRIQYARD_URL=https://10.42.0.11:7420 BRIQYARD_TOKEN=$(sed -n "s/^token: \"\(.*\)\"/\1/p" /etc/briqyard/config.yaml) BRIQYARD_TLS_FINGERPRINT=$(briqyardd --config /etc/briqyard/config.yaml tls-fingerprint); bash /root/e2e.sh'
ALLOW_SKIPPED=1 BRIQYARD_URL=https://fleet.example.com BRIQYARD_TOKEN=<the fleet's token> hack/fleet-smoke.sh
```

e2e runs on the host (endpoints are vRack addresses, and it needs GNU tools) and needs a
`backup.store` in the host's config: the real bucket (its test backups go, destroyed machines'
after `keep_destroyed_days`), or `file:///var/lib/briqyard/backups` for this run. With the
bucket, the raw-backups section (it reads and writes the store's files) is skipped: 5 checks
fewer. With `storage.key: fleet`, the encryption section skips the 3 checks of a key file (the
key's absence from files and log, a start without it). On the host it checks the host ports
too (the edge's port 80 from a machine, the API dropped). The fleet
smoke runs from anywhere that reaches the fleet and touches no real host: on a real fleet it
skips the sections that drain, forget or upgrade the dev host `local`, says so, and needs
`ALLOW_SKIPPED=1` to exit 0.

**8. The first day**, what to watch:

| What | Where |
|---|---|
| Errors | `journalctl -u briqyardd -u briqyard-fleet -o cat \| jq -c 'select(.level != "INFO")'`, and the edge's |
| The host | `briqyard host ls`: `ready`, conditions false, last seen within 15 s |
| After a reboot | `getent hosts fleet.example.com` on the host: the fleet's vRack address (`10.42.0.11`), and the host `ready` again |
| The disks | `zpool status -x` says all pools are healthy; `zpool list byard` |
| Memory | `free -g`; `arc_summary \| head -30`: the ARC under its cap; the edge's use |
| Machines | `briqyard top`, `briqyard events --watch` |
| The kernel | `dmesg -T \| grep -iE 'kvm\|oom\|nvme\|mce'` |
| The public interface | `nft list chain inet briqyard_host input`: the drop counter grows with the internet's scans |

Never enable `nftables.service` or ufw: they flush every table, ours and the daemon's. Never
let Docker write rules (step 6). After a kernel upgrade, check that `ip -br link` still names
the public interface as `/etc/briqyard/firewall.nft` does: the rule `iifname != "<public>" accept` lets everything in
once the interface is renamed (fix the name, `systemctl restart briqyard-firewall`).

**9. Undo**: `briqyard host retire <id>` (drained, forgotten once it runs nothing). On the
server: the edge stopped, `systemctl disable --now briqyardd briqyard-firewall`,
`nft delete table inet briqyard_host`, `zpool destroy byard`, `sgdisk -d <n>` the `briqyard-pool` partition of each
disk (`sgdisk -p`), `rm /etc/netplan/60-briqyard-private.yaml && netplan apply`. Or reinstall
it from the OVH manager. Locked out of SSH: Netboot in rescue mode, mount the root RAID
(`mdadm --assemble --scan`), remove `etc/systemd/system/sysinit.target.wants/briqyard-firewall.service`,
reboot from the disk.

### A KVM runner for the suites (later)

On a server of its own, never one that runs customers' machines: a job installs a daemon,
kills it, and runs as root.

1. Bootstrap it as a host without `FLEET_URL` (`hack/bootstrap-host.sh`, a file or one disk
   for the pool), so it has ZFS, Firecracker, the kernel and the unit.
2. `useradd -m runner`, with `runner ALL=(ALL) NOPASSWD:ALL` in `/etc/sudoers.d/runner` (the
   suites install and restart the daemon), and Rust for that user (`rustup`, the musl target).
3. GitHub, briq-cloud/briqyard, Settings, Actions, Runners, New self-hosted runner, Linux x64:
   as `runner`, download it, `./config.sh --url https://github.com/briq-cloud/briqyard --token
   <token> --labels kvm --unattended`, then `sudo ./svc.sh install runner && sudo ./svc.sh start`.
4. A job `runs-on: [self-hosted, kvm]` that builds, installs (as `hack/vm.sh install` does,
   without Lima) and runs `hack/e2e.sh` and `hack/fleet-smoke.sh`.

A self-hosted runner runs whatever a workflow says. On this private repository that is only
us. Never let a public pull request reach it: before the repository goes public, the runner
goes into a runner group limited to this repository, the KVM job runs on `push` to `main`
(never on `pull_request` from forks), and outside contributors' workflows need approval.

### CPU reservations

`size.vcpus` is the guest topology. Optional `size.cpu_millis` reserves CPU in thousandths
of a CPU, between 1 and `vcpus × 1000`; omission reserves whole CPUs. The reservation is what
placement and quotas count and the machine's `cpu.weight` when the host is busy; there is no
`cpu.max`, so an idle host lets a machine use more (ADR 0150). A running machine keeps the
ceiling of the runtime that started it until its next start. Fractional reservations require
the jailer and cgroup v2. The CLI accepts `--cpu-millis` on machine run/set,
namespace gateway set and namespace quota set. Reports expose precise `cpu_millis`
separately from guest CPU count. Both legacy `vcpus × 1000` and explicit `cpu_millis`
quotas apply when both are set.

Upgrade hosts before the fleet: the new fleet will not place work on hosts that do not
report precise CPU reservations. CPU-bearing PATCH requests to old hosts are refused.
A backup records its captured size for restore placement. For older sealed backups without
that metadata, provide an explicit restore size when restoring through the fleet.

## Unresolved startup

Before backing or network recovery, the daemon waits for retained execution protection
deadlines plus five seconds of clock uncertainty. Existing VMMs and kernel networking
remain untouched during this wait. A clock rollback or invalid protection state refuses
startup; inspect the startup error before retrying. This wait does not clear unresolved
namespace mutation tickets.

`memory_protection` with `recovery_unresolved` refuses placement across the host.
The host-condition alert fires when this condition remains true for a minute.
Recovery waits up to 10 seconds for previous service members before reconciliation.
It never exempts or signals an unknown process. It also waits up to 60 seconds
for VMMs that are exiting as it starts; one still not gone then is logged
(`VMM still exiting`, with its pid and process state) and keeps the host closed
(ADR 0189). The API does not serve during these waits; queued connections can reach their request deadline. After timeout,
only health, status, metrics and OpenAPI routes serve; other routes return 503
while the fault remains. Read-only machine records retain endpoint listeners:
recorded running machines keep forwarding traffic, without wake or adoption.
It needs the existing state filesystem mounted and readable.

After a service-membership timeout, the daemon continues observing membership.
Once only the daemon remains, it exits non-zero and systemd restarts full recovery
automatically. Existing VMMs survive and are adopted. The fault never clears in
that process; persistent members retain one fault timestamp and trigger the alert.
Other barrier errors, including a failed background observation, need operator
recovery. Flapping membership can cause at most one recovery restart per ten
seconds, below the official five-starts-in-ten-seconds limit. Continued external
interference can repeat this indefinitely; spawning remains closed each time.

1. Read `sudo journalctl -u briqyardd -o cat`. Find `startup service settlement
   failed` or `native recovery barrier unresolved`. The timeout lists PIDs, exe
   paths and process state observations. Inspect all members with
   `sudo cat /sys/fs/cgroup/system.slice/briqyardd.service/cgroup.procs`.
2. Inspect each named process again: `sudo readlink /proc/PID/exe` and
   `sudo ps -p PID -o pid,ppid,lstart,stat,wchan:32,comm`. PIDs can be reused:
   the log is an observation, not permission to kill the current numeric PID.
   Do not signal a possible launcher or an unidentified process. For a verified
   stopped read-only send, continue it so its closed pipe can end it. Let mutating
   ZFS/network helpers finish; inspect their outcome before restarting recovery.
3. A process in `D` is in uninterruptible kernel sleep. SIGKILL does not prove it
   exited. Investigate storage/pool or device health (`zpool status`, kernel logs).
   Restore the underlying I/O; if it cannot complete, arrange host maintenance
   and reboot. Admission remains refused for the whole host while it survives.
4. Once unexplained members are gone and any state changes are understood,
   wait for `previous service members exited; restarting for full native recovery`
   and the automatic restart. If observation failed or another barrier error stays
   latched, run `sudo systemctl restart briqyardd`. Check `briqyard status`: `memory_protection`
   must clear, then verify a create. Never remove the domain lock, move unknown
   PIDs to another cgroup, or edit membership to force the barrier open.

## Scoped execution listeners (ADR 0124)

Default off. Enable only after native qualification. Both listeners require TLS even
on loopback and a port separate from the administrator API. The daemon accepts:

```yaml
execution:
  listen: 127.0.0.1:7441
  cert: /etc/briqyard/execution-cert.pem
  key: /etc/briqyard/execution-key.pem
  journal: /var/lib/briqyard/state/scoped-host
  credentials: /etc/briqyard/execution-credentials.json
  verification_keys: /etc/briqyard/execution-keys.json
  central_issuer: central
  authority_issuer: authority
  audience: runtime
```

The fleet's `execution` contains that object under `channel`, plus `host_id`,
`host_url` (dedicated HTTPS endpoint), `authority`, `key_id` and `signing_key`
(PKCS8 Ed25519 file). Its journal is a separate private directory with an existing
private parent. The host must already be in the trusted registry with its certificate
pin. The daemon endpoint uses a certificate matching that pin.

The optional `execution.continuation` contains a fixed HTTPS `url` and absolute
`credential_file`. The URL must have a non-root path without userinfo, query or
fragment. The file holds a dedicated bearer, without a newline, at 0600. It must
be separate from the credentials bundle and differ from all six credential values.
The callback receives only `{operation_id, previous_sequence}`; its strict success
reply is `{state: "continued" | "recovered" | "not-needed"}`. Requests have a
ten-second deadline and 4 KiB request/reply limits, without redirects or retries.
Omission preserves legacy execution and refuses renewable issuance. Configuring a
validated callback enables negotiation of `renewable_exec_v1`; commands still need
the signed mode, exact installed state and qualified clocks. Install this configuration
only after the disposable native renewal proof and deployment qualification pass.
The callback cannot mint or extend authority by returning success: each extension
still requires the independently verified signed continuation and protection receipt.

Credentials JSON has `host_installer`, `host_execution`, `central_installer`, `gateway`,
`host_administrator` and `fleet_administrator`. The four scoped values must be distinct
from one another and both administrator values. A process that never presents an
administrator bearer (the standalone authority) may instead carry
`host_administrator_sha256` and `fleet_administrator_sha256`: the SHA-256 of the bearer,
64 lowercase hexadecimal characters (`printf %s "$BEARER" | sha256sum`). Per role, give
the plaintext or the digest, never both; the distinctness check then compares digests
in constant time. The daemon's own check of `host_administrator` against its `token` is
unchanged, so the daemon's bundle keeps the host plaintext.
The digest is unsalted: anyone who reads it can test guesses offline. Use a random
high-entropy bearer (for example 32 random bytes in hex), never a chosen word, and keep
the configuration and bundle at 0600 like any file that names an administrator. The
digest of the empty string is refused. Keep the file and private keys at
0600, owned by the service user. Verification keys are a JSON array of objects with
`kid`, `role` (`central` or `authority`), `issuer`, `authority` (null for central), and
`public_key` (32 raw byte values). Files are bounded and read once at startup.

A synchronised Linux kernel clock is required for scoped admission and release of
protection. Clock loss refuses admission, protected broadening and idle stop;
explicit removal and revocation remain possible. Retained protection adds at least
60 seconds to recovery before a fresh qualified observation can release it. Removing
execution configuration does not remove protection or the permanent compatibility
floor. Do not manually prune or replace scoped journals to recover capacity. The authority
automatically compacts only fully acknowledged expired credentials during a qualified write;
all refusal evidence and the fixed bounds remain (ADRs 0124 and 0144).

### Standalone authority

```sh
briqyard-fleet --config /etc/briqyard/authority.yaml authority
```

This mode reads a separate strict configuration and opens only the execution listener.
It starts no registry, placement, bootstrap, host polling, backup or administrator API.
The file must exist. Its required root fields are:

| Field | Value |
|---|---|
| `execution` | Fleet execution object above: `channel`, `host_id`, `host_url`, `authority`, `key_id`, `signing_key` |
| `host_tls_fingerprint` | Independently provisioned host certificate pin |
| `host_administrator_sha256` | SHA-256 of the host administrator bearer, lowercase hex |
| `fleet_administrator_sha256` | SHA-256 of the fleet administrator bearer, lowercase hex |

Each administrator is given by its digest, so no administrator bearer needs to exist on
the authority's host. Per role, `host_administrator_file` / `fleet_administrator_file`
(absolute path to the bearer) is still accepted in place of the digest for this release
and will be removed in the next; giving both forms for one role, or neither, refuses
startup. The digests must match the administrators in the credentials bundle (plaintext
or digest there).

An administrator file, where still used, contains the exact bearer bytes, without a
trailing newline, at 0600 and owned by the service user, bounded to 4 KiB. Unknown root
fields, normal fleet configuration fields, missing files, malformed pins or digests and
mismatches with the credentials bundle refuse startup. A separate service must
own this process and its journal; do not share registry or journal files with another
process. Use the normal fleet command for administrator placement and management.

Clock loss during installation leaves the intent pending. Loss after ACK persistence
retains the evidence with a permanent refusal key. A recovered clock cannot replay or
revive that intent. Reconcile under a fresh intent and the required fencing protocol;
never remove refusal evidence. Native qualification of the real authenticated guest
path is still required before the first protected admission.

To inspect authority capacity without changing the journal:

```sh
briqyard-fleet authority journal-project <journal.json> <qualified-lower-bound-ms>
```

Pass an already-qualified absolute epoch lower bound in milliseconds. The command reports
input and projected bytes, credential reclamation, count changes and aggregates for every
retained category. JSON formatting differences do not count as credential reclamation. It
takes no writer lock, reads no fleet configuration or credentials, rotates no epoch, writes
no files and makes no network calls. It prints no token, identifier or record contents.
Failure diagnostics go to stderr; stdout stays empty on failure. It neither qualifies the
supplied bound itself nor proposes manual record processing; it answers only whether that
bound would reclaim credential bytes and how much history would remain.

The authority retires evidence on every qualified write ([ADR 0149](adr/0149-authority-journal-retirement.md)):
expiring records 1 h after their last expiry, the rest once the host's registration
generation moved past theirs. Within one generation each installation still leaves about
3 KB. Watch for these log lines, `diagnostic = "execution_journal"`:

| Line | Meaning |
| --- | --- |
| WARN `execution journal near capacity after retirement` (`percent`) | the fullest cap is at 75 % or more after the sweep |
| ERROR `execution journal full` | an installation was refused with `Full` |

A commit copies and serialises the state once, and `journal.json` is byte-identical to the previous path ([ADR 0174](adr/0174-lean-journal-commit.md)). The authority and the daemon each read `BRIQYARD_JOURNAL_COMMIT` once at startup, before their journal opens (the guarded authority's included, from its first write), and log the mode they hold, `execution authority journal commit` and `execution host journal commit`, with `commit = "lean"` or `"legacy"`.

| Value | Path |
| --- | --- |
| unset, `lean` | the default: one copy and one serialisation per commit |
| `legacy` | the previous path, to roll the change back without a new release. A restart applies it. The daemon reads `/etc/briqyard/briqyardd.env` at its next start, by a hand-over (ADR 0041). The regional authority reads the environment of its own unit: add `Environment=BRIQYARD_JOURNAL_COMMIT=legacy` in a drop-in, or in the env file of the unit when it loads one (`/etc/briqyard/fleet.env` for briqyard-fleet in a container). A unit with neither takes the default |
| anything else | a WARN `unknown BRIQYARD_JOURNAL_COMMIT, using the lean journal commit`, and the default |

The switch and the legacy path are removed once a release that carries the lean path has served production hosts.

### Journal files, refused opens and rollbacks (ADR 0175)

Each execution journal is a directory: `journal.json` (the snapshot), `journal.next` (only while a
write is in progress or went wrong), `writer.lock`, and `journal.log` while the journal
[writes a log](#switching-the-journal-log-on). A journal stopped cleanly is one v1 `journal.json`
file. A `journal.json` that starts `{"v":2,` is a v2 snapshot with a log beside it; every runtime
older than that release refuses it.

A refused open stops the whole daemon (or the authority). Nothing below is run while the unit
runs, and none of it is guessed: **read the refusal first** (`journalctl -u briqyardd` or
`-u briq-execution-authority`), then find it here.

| Refusal | Meaning | Do |
| --- | --- | --- |
| `execution journal persistence unavailable` with a `journal.next` in the directory | A write went wrong: the file is retained as uncertain evidence. It is never removed or retried, today or with a log | [A retained `journal.next`](#a-retained-journalnext) |
| `journal.log ends in an incomplete frame` | A crash inside one append | [A torn tail](#a-torn-tail) |
| `journal.json is v1 but journal.log holds frames`, `journal.json is v2 but journal.log is missing`, `journal.log is present without journal.json` | Files of different moments: a restore of one file, or an archive that moved only one | Do not repair. Restore both files from the same copy, or keep the files for the owner |
| `a journal.log frame before the last is damaged`, `… do not follow the snapshot one by one`, `… belongs to another instance`, `… holds frames at or below the snapshot mixed with frames above it`, `… has a format this runtime does not know` | The log is not what a writer produces | Do not repair and do not run `repair-tail` (it refuses). Keep the directory for the owner |
| `a frame removes a key the journal does not hold` | A frame that cannot follow its snapshot: a log from another moment or a damaged disk | Do not repair and do not run `repair-tail` (it refuses). Keep the directory for the owner |
| `journal.log is larger than a log may be (32 MiB)` | A log no writer of this format produces (a writer snapshots at 4 MiB): a file replaced or grown by hand, or a newer release that raised its threshold past this reader's bound | Do not repair; `journal fold` of this release refuses it too. Start the release that wrote it and stop it with SIGTERM, which folds, then roll back. Keep the directory for the owner |
| `a guarded open needs a v1 journal.json with no log or an empty one` | A sealed start found a live log | Stop the predecessor with SIGTERM if it runs, or `journal fold` its directory, then start again |

#### Switching the journal log on

By default every commit rewrites `journal.json`. With the log on, a commit appends to
`journal.log` and syncs it, so its cost no longer grows with the file
([ADR 0193](adr/0193-switching-the-journal-log-on.md)). Set it per process; a restart applies it:

| Journal | Unit | Where |
| --- | --- | --- |
| host | `briqyardd` | `BRIQYARD_JOURNAL_LOG=on` in `/etc/briqyard/briqyardd.env`, applied by a hand-over |
| regional authority | `briq-execution-authority` | `Environment=BRIQYARD_JOURNAL_LOG=on` in a drop-in, or in the env file the unit loads |

Each logs what it holds, `execution host journal log` or `execution authority journal log`, with
`log = "on"` or `"off"`. The open converts a v1 journal; nothing runs by hand.

- **Every script that reads a journal reads it through `journal read`** (below) before the log is
  on: `journal.json` alone is then a stale snapshot.
- **Off again:** remove the setting and restart. The open folds the log into a v1 file.
- **Rollback** to v0.2.28 or later needs nothing: it reads the log and folds it.
- **Disk full:** the failed write can leave an incomplete frame. Free space, then
  [a torn tail](#a-torn-tail).

#### A retained `journal.next`

A write goes through `journal.next`: created, written, fsynced, then renamed over `journal.json`.
A write that fails before the rename leaves `journal.next` behind, and the runtime refuses to open
until an operator moves it: it is uncertain evidence, never removed or retried by the service. So
`journal.json` holds every commit that was acknowledged, and `journal.next` at most the one commit
that failed, whose caller got an error and made no external effect. This holds with a log too.

1. Stop the unit, if it runs.
2. Keep the evidence: `cp -a <dir> <dir>.evidence-<date>` on the same host, with the failure's
   log lines (`journalctl -u <unit>`, `execution journal persistence unavailable`).
3. Find why the write failed (a full disk, a read-only mount, an IO error in `dmesg`) and fix it,
   or the next write fails the same way.
4. Move the file out of the directory: `mv <dir>/journal.next <dir>.evidence-<date>/`. Start the
   unit.

#### A torn tail

The release carrying ADR 0175's reader, and every later one, refuse a log whose last frame is incomplete. It is a crash inside one `write`,
or a disk that lost data it had acknowledged; open cannot tell which, so it never truncates.

```sh
sudo -u <owner> briqyard-fleet journal read <dir>      # incomplete_tail: true, and the seq it holds
sudo -u <owner> briqyard-fleet journal repair-tail <dir>
```

With the unit stopped, `repair-tail` takes `writer.lock`, copies the bytes after the last complete
frame into `journal.tail-<seq>-<unix time>` (mode `0600`, fsynced), then truncates the log to its
last complete frame. It prints the archive, its size and the last `seq`. It refuses a running unit,
a log with no torn tail, and a log damaged anywhere but its end. Start the unit. Keep the archive
with the incident: an acknowledged commit lost to a lying disk shows as a complete payload in it.

`hack/qualify.sh` and `hack/chaos.py` kill processes thousands of times: a torn-tail refusal after
a kill is an expected outcome there, and `repair-tail` is its recovery step.

#### Reading a journal from a script

```sh
briqyard-fleet journal read <dir>
```

Prints one JSON object: `format`, `seq`, `log_bytes`, `bytes` (the size of the v1 state, grants
and tokens included), `incomplete_tail`, and `state`, the folded v1 state with every grant and
allocation token of a delegation intent replaced by its digest. It never takes `writer.lock` and
changes nothing, so it can run beside a running unit; there it can report `incomplete_tail: true`
(a writer in the middle of an append) or fail with `journal_changed` (a snapshot replaced
`journal.json` under the read: run it again). Rarely, a restart that empties the log under the read
gives a damaged-frame refusal: run it again before believing it. Run it as root or as the owner of the directory. Fail
closed on an incomplete tail of a stopped unit. `briqyard-fleet authority journal-project`
accepts the directory as well as `journal.json`.

#### Before a rollback below this release, and before a guarded open

The installer refuses a runtime that cannot read a log (older than v0.2.28). To install one by
hand, fold first, with **both units stopped**:

```sh
sudo -u <owner> briqyard-fleet journal fold <journal-dir>   # each of the two journals
```

It writes the v2 journal back as v1 as a clean stop does, keeping its instance, and prints
`{"folded":true}`; `false` means the journal was already v1. It refuses a torn tail
([above](#a-torn-tail)) and a running unit. A stop with SIGTERM folds, but the service exits
successfully even when the fold failed (`… not folded at stop`, `… busy at stop`): run the command
on each journal and read its answer. One stopped with SIGKILL, or after `TimeoutStopSec`, or killed
by a crash, or left by a hand-over, is v2 plus a log until it opens or is folded.

The sealed (guarded) authority start accepts only a v1 `journal.json` with no log, or an empty log (no frames). Stop its
predecessor with SIGTERM, or fold its directory, before it.

#### Probe

`briqyardd execution-journal-capabilities` and `briqyard-fleet execution-journal-capabilities`
print `execution-journal-log-v1` (reads a log), then `execution-journal-log-writer-v1` (can write
one; v0.2.28 to v0.2.35 print the first line only). An older binary fails the command: that failure
is how a caller tells a runtime that cannot read a log. `scoped-execution-capabilities` is unchanged.

Every operation of the regional authority listener that takes the issuer lock logs one INFO line, `diagnostic = "execution_authority_timing"`, to split queueing, holding, journal commits and host calls. It carries no grant, token, key, id or payload.

| Field | Meaning |
| --- | --- |
| `op` | `register`, `discover`, `ownership`, `protect`, `delegation`, `invalidate`, `revoke`, `observe`, `operation_active`, `operation_protect`, `operation_continue`, `renewal_observe`; `exec` is three lines: `exec_prepare`, `exec_dispatch`, `exec_finish` |
| `outcome` | `ok`, `cancelled`, or the refusal class: `bad_request`, `not_found`, `conflict`, `unprocessable`, `internal`, `bad_gateway`, `unavailable`, `timeout`, `error` |
| `lock_count`, `lock_wait_ms`, `lock_held_ms` | acquisitions, time queued for the lock, time holding it (publish included) |
| `commit_count`, `commit_ms` | journal commits and their summed time |
| `commit_write_ms`, `commit_file_fsync_ms`, `commit_rename_ms`, `commit_dir_fsync_ms` | `commit_ms` split by stage (the serialisation is in `commit_ms` only) |
| `rpc_locked_ms`, `rpc_unlocked_ms` | host calls made while holding the lock, and outside it |
| `total_ms` | the whole operation, or the segment of `exec` |

A cancelled operation (handler timeout, client disconnect) logs its line with `outcome` `cancelled`, including the lock wait or host call it was in when cut. The guarded-transition service (`protected`) is not served by any listener yet and logs no timing line.

Expiring records leave within about an hour once installation churn drops. What stays is
the residue of the host's current registration generation. Only the control plane's
registration rollover to the next generation frees it, and its sweep recovers a full journal
with no file edits. The rollover follows a runtime upgrade or a restart of the authority or
the host, which voids every live installation on that host, and the control plane refuses it
while anything is live or pending.
