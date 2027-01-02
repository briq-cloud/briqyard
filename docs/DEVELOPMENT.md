# Development

briqyard is a Rust workspace. The daemon and the init only run on Linux with KVM; the API
types, the CLI and the unit tests build anywhere; the tests of image extraction and of the init
run on Linux only. The init's test that changes users needs root, so it is `#[ignore]`d: CI
runs its test binary as root (`--ignored run_as`, `.github/workflows/ci.yml`); in the VM, the
same step.

Native PR evidence comes from the `native` GitHub Actions workflow on `ubuntu-24.04`
with KVM and a disposable encrypted ZFS pool. Relevant PRs test their exact head, except a draft (marking it ready starts the run);
manual dispatch accepts a ref. Main's `native-cache` job in `ci.yml` writes the build cache these jobs read ([ADR 0108](adr/0108-ci-builds-once-per-cache.md)). The job summaries contain e2e, fleet-smoke, scale, stress, monitoring, two-hosts and restore counts
and durations; the `native-*-log` artifacts contain their complete output. These checks are
not required checks yet. Stress, monitoring, alerts, qualification, restore and scale run on separate runners in parallel. On a PR, `monitoring` and `alerts` run only when a path they read changed (`hack/native-suites.py` holds the list; a release PR and a dispatch run them, [ADR 0110](adr/0110-select-monitoring-suites-by-diff.md)). The qualification suite (`hack/qualify.sh`, [ADR 0095](adr/0095-qualification-batch.md)) kills the daemon, the fleet and the VMMs mid-operation, checks isolation and OOM containment against real attempts, and fills the pool. The alerts suite drives the production Grafana rules to firing and resolved against a local webhook, and the monitoring suite does so for Not answering ([ADR 0094](adr/0094-alerts-fire-and-resolve-in-ci.md)). Monitoring covers a
ready daemon and an explicitly unreachable registered host (18 checks). The two-host job boots
an independent Ubuntu 24.04 QEMU/KVM host (2 vCPUs, 6 GiB), provisions it through the shared
bootstrap and development installer, and runs all 29 two-host, 10 restore and 8 stopped-move
reader checks.
The parallel restore suite emits JSONL results for files, bytecode, both disks,
Postgres, backup chains and interruption. After the existing two-host suites, the
off-host qualification uses a fleet-held source key, destroys its source machine,
stops that daemon and restores the workload on the second host (ADR 0103).
Both restore runs use three independent Postgres rounds. Their final gates require
interruption and off-host results respectively; a skipped required check fails.
`native-two-host-logs` retains both suites, host journals and boot measurements. Manual
dispatch can select `two_hosts_only` for targeted validation
([ADR 0089](adr/0089-native-suites-in-ci.md)), or `suites_only` (for example `qualification`) to run only the named suites of the matrix and skip the other jobs
([ADR 0110](adr/0110-select-monitoring-suites-by-diff.md)).

`native firecracker` (dispatch only) qualifies a Firecracker candidate: the head's daemon installed with the checked bundle of a `firecracker-checked` or `release` run (`bundle_run`, `bundle_artifact`), then the e2e and fleet suites and `hack/native-ci-flood.sh`: exec latency under a guest disk flood for each `block_queues` setting (`queues`, default `off`: a number needs a ref whose daemon has the setting), and suspend → wake → suspend (cells in the step summary and `native-firecracker-logs`).

On a qualification failure, the `native-qualification-case` artifact contains one file:
`qualification-case.json`, for example `{"failure_id":"backup_catalog"}`. The ID names
the first recorded failed assertion, not necessarily the root cause. Isolation, traffic and
protection checks share the single ID `security_checks`. When no assertion recorded a
failure, `setup` and `teardown` name a known stage; otherwise the ID is `unknown`.
After the existing log steps, the workflow publishes a value from its own fixed table.
It reads bounded markers under a private runner temporary directory, never suite or
helper output. A failed log capture yields `unknown` even if an assertion failed.
A cancelled or lost runner may leave no receipt; absence is not a pass.

The `scale` job of the `more-suites` matrix runs `hack/native-ci-scale.sh` on its own runner (9 checks, [ADR 0099](adr/0099-leaf-goes-with-its-vmm.md), [ADR 0109](adr/0109-scale-on-its-own-runner.md)): 6500 idle machine cgroups with no record and 60 of stopped machines, a daemon restart; the daemon must open its barrier, report memory protection healthy, accept a create and retire the leaves in background after serving within 480 s. It runs from the workflow revision, so a manual dispatch with an older `ref` runs it against that source.

## Bootstrap source

Edit `hack/bootstrap/host.sh` (host setup), `runtime.sh` (installation helpers),
or `install.sh` (installation and activation), then regenerate the standalone artifact:

```sh
python3 hack/assemble-bootstrap.py
python3 hack/assemble-bootstrap.py --check
python3 -m unittest discover -s hack -p 'test_bootstrap*.py'
```

Commit `hack/bootstrap-host.sh` with the fragments. The fleet embeds this file;
SSH, join delivery, raw downloads and native suites require no adjacent files.
The test entry point also checks the assembly, so CI and release checks reject stale output.
Preparation tests in the runtime suite cover stalled downloads before host mutation, local-only artifact activation, receipt integrity and replay refusal (ADR 0135).

Suites live in `hack/bootstrap_tests/` ([ADR 0134](adr/0134-bootstrap-source-fragments.md)).

## Scoped execution native proof

On a fresh disposable native CI runner, build the normal native artifacts plus:

```bash
cargo build --release -p briqyard-testing --features scoped-native --bin scoped-execution-native
cargo test --release -p briqyard-fleet --no-run --message-format=json |
  jq -r 'select(.reason == "compiler-artifact" and .target.name == "briqyard-fleet" and .profile.test and .executable != null) | .executable' > target/scoped-native-fleet-test
bash hack/native-ci.sh "$PWD"
bash hack/scoped-execution-native.sh
```

The native workflow runs this proof after its ordinary suites on the same disposable fixture.
`native-ci.sh` supplies the checked bootstrap/development installer.
It installs separate authenticated TLS host and authority listeners, local signing keys,
and distinct role credentials. Two public Alpine guests and a registered namespace gateway
form the discovered closure. Central-signed grant/allocation installation precedes projection
lookup and synchronous scoped guest execution. A counter, duplicate operation and second
scoped read check no replay; a direct authenticated host-status request checks its journal.
Manual dispatch of older refs without this harness skips only the scoped proof. Wrong pins,
wrong roles and a grant omitting the native gateway must refuse. The trap removes the owned
namespace, stops the authority and restores the daemon configuration. It retains the host's
compatibility floor; the runner must be disposable.

The same gate then runs `execution_service::native::renewable_service_callback_host_guest`
from the compiled fleet test binary. The fixture uses the configured production constructor with an injected callback.
An unconfigured production constructor refuses renewable issuance. The callback re-enters the real
Service to observe, protect and install an exact signed continuation while dispatch is open.
A quiet guest reaches its full 60-second timeout across the original allocation window with
one unit per quota bucket. Duplicate continuations and dispatch IDs are status-only. Source
refusal expires the initial lease; active revocation wakes quiet I/O. An ordinary scoped
fixture counter verifies exactly three guest starts. The gate also runs the original
monotonic-activation and completion-owner regression tests. This exercises the generic
callback port; fixed HTTPS callback delivery has separate transport tests.

A second daemon cannot safely share a development VM: startup requires the official unit
identity and host networking uses fixed tables. Do not run this disposable harness against
an owner's development daemon or override its runner check. Linux unit regressions may run
under the shared VM lock without changing the daemon. The disposable gate is still required
before enabling production renewal.

This finite proof does not replace crash/recovery, lifecycle invalidation, concurrent
revocation, streaming/files or the full qualification suite. A compiled harness alone is
not native qualification evidence.

On failure, the scoped fixture emits fixed installation refusal stages and verifier
categories. The collector reads at most 64 KiB and 128 lines per source, ignores
unknown events and fields, and never forwards raw authority or host logs. Authority
and callback diagnostics remain private until the existing cleanup trap removes them.
Run its parser regressions with `python3 hack/test_scoped_execution_diagnostics.py`.


## On a Linux host with KVM

```bash
apt install zfsutils-linux nftables e2fsprogs build-essential pkg-config
cargo build --release --workspace
```

You also need a Firecracker binary and an uncompressed guest kernel. Firecracker's own CI
publishes both; `hack/bootstrap-host.sh` downloads the pinned release and kernel (checked
against their digests) into `/usr/local/bin/firecracker` and `/var/lib/briqyard/vmlinux` (and
does everything else a host needs: run it on a fresh server).

A ZFS pool for the disks, encrypted as on every host (ADR 0026; the daemon refuses one that is
not). For development, a file-backed one with its key in a file, what `hack/config.dev.yaml`
names (`storage.key: file:/etc/briqyard/pool.key`):

```bash
mkdir -p -m 0700 /etc/briqyard
(umask 077; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > /etc/briqyard/pool.key)
truncate -s 30G /var/lib/briqyard/pool.img
zpool create -o ashift=12 -O compression=lz4 -O atime=off -O encryption=aes-256-gcm \
  -O keyformat=hex -O keylocation=prompt byard /var/lib/briqyard/pool.img < /etc/briqyard/pool.key
```

A pool made before ADR 0026 is not encrypted and cannot be made so: on a dev VM, destroy every
machine (`briqyard machine ls`, `machine rm`), stop the daemon, `zpool destroy byard`, remove
`pool.img` and `/var/lib/briqyard/{state,run,images,jail,backups}` (the daemon never mounts
its datasets over files), then make the pool as above. `fc2` is made again by the bootstrap
(below) with its key from the fleet: remove its `/etc/briqyard/config.yaml` too, so the script
writes `storage.key: fleet`. The dev fleet is `tls: off` (fc2 reaches it through the Mac's
port forwards, so it sees Lima's forwarder, not fc2): a host's calls are checked by their token
alone there, not by their address (ADR 0026); the address check is in the unit tests. The dev VMs are aarch64, where OpenZFS's AES-GCM has no
accelerated code: their disks are about 3.5 times slower encrypted (ADR 0026).

Then install the build with `hack/install-dev.sh` (as `hack/vm.sh install` does) and start `briqyardd.service`, and `briqyard status`. The daemon does not start by hand (`sudo briqyardd --config …` stops with the name of the check that failed): its startup barrier (ADR 0068) accepts only the process of the official unit, the `Id`, `ControlGroup`, `FragmentPath`, `MainPID` and command line that systemd reports for `briqyardd.service`, because a host's recovery after a crash must know that nothing else of the daemon's cgroup can still be running.

## On a Mac

Apple silicon M3 or later with macOS 15 or later can run a Linux VM that has `/dev/kvm`:

```bash
brew install lima
limactl start --name=fc --vm-type=vz --nested-virt --cpus=6 --memory=16 --disk=60 template://ubuntu
```

**The VMs are one shared bench.** Every checkout and session on the Mac installs its build into the same daemons, so a suite run while another tree restarts them fails for nothing (or passes against the wrong build). `hack/vm-lock.sh COMMAND` runs the command under one lock, a kernel lock on `/tmp/briqyard-vm.lock` that the system releases when the command ends, however it ends: it waits while another holder runs, saying who. `hack/vm.sh install|restart|stop|e2e|fleet` take it themselves. A suite run by hand, the stress driver, or a change to fc2 goes inside it:

```bash
hack/vm-lock.sh bash -c 'hack/vm.sh install && limactl shell fc bash hack/e2e.sh && limactl shell fc bash hack/fleet-smoke.sh'
hack/vm-lock.sh limactl shell fc python3 hack/stress.py --crash
cat /tmp/briqyard-vm.lock             # who holds it while it is held: pid, tree, since
```

Build and edit outside the lock; hold it only while the VMs run your build, and leave both hosts `ready` with no machines of yours behind.

`hack/vm.sh install` requires `BRIQYARD_CHECKED_BUNDLE` (a local path also visible in the VM)
and `BRIQYARD_CHECKED_BUNDLE_SHA256` (the digest from a trusted release manifest). Use an
official release whose tag resolves to the successful release workflow's source commit;
check the asset digest and architecture-specific `SHA256SUMS` before supplying it. The
helper checks the bundle against the current source pin and reuses bootstrap's complete
provenance, validation and member checks. It stages the bundle beside the four local
binaries and includes all five assets in the local release manifest. It downloads nothing.
A missing or incompatible bundle fails before build or installation.

Fleet smoke requires every registered host to answer: global listings deliberately fail
when a host is down. Starting a provisioned second VM may suffice; first verify its daemon,
registration and empty dedicated fixture state. The suite can place a test machine there,
and temporarily drains other ready hosts during the local host upgrade. Its upgrade
activates the checked Firecracker and jailer plus immutable init paths; repeat lifecycle
validation against those resulting bindings when they differ from the previous run.


fc's pool is on a Lima disk of its own, so a full root disk can no longer suspend it:

```bash
limactl disk create byard-pool --size 40GiB
limactl stop fc
limactl edit fc --set '.additionalDisks = [{"name":"byard-pool","format":false}]'
limactl start fc
```

then, in fc, the pool as above on the disk instead of a file (`zpool create … byard /dev/vdb
< /etc/briqyard/pool.key`). A restart of fc gives it a new SSH host key, and the dev fleet has
the old one pinned for its own host: `hack/vm.sh install` removes that stale `127.0.0.1` line
from `/var/lib/briqyard-fleet/known_hosts`, so the smoke's `host upgrade` pins the new key.

Inside it, follow the Linux steps (Rust, ZFS, Firecracker). The repository is mounted read-only
in the VM at the same path; `hack/vm.sh` builds there, installs the binaries, writes the systemd
unit and restarts the daemon:

```bash
hack/vm.sh install     # build in the VM, install, restart briqyardd
hack/vm.sh logs        # follow the daemon's log
hack/vm.sh e2e         # install, then run hack/e2e.sh inside the VM
```

One target dir per tree in the VM (`$HOME/target-<tree's directory>`, the unit tests' too):
cargo hashes a path package relative to its workspace, so a shared one hands out another
tree's builds. Delete it when the worktree goes.

Everything under nested virtualization is slower than on a real server; the timings are not a
benchmark.

`hack/vm.sh install` also runs `hack/install-mirror.sh` in fc: Zot on `127.0.0.1:7440`, the
registry mirror of ADR 0036, which `hack/config.dev.yaml` names for Docker Hub. Lima forwards
it to the Mac's loopback, which fc2 reaches as `host.lima.internal` (Lima's user network, no
port forward to add), so fc2's `/etc/briqyard/config.yaml` says
`registry_mirrors: {docker.io: "http://host.lima.internal:7440"}`. A host configured before
then: add the line and hand over (`systemctl kill --kill-whom=main --signal=SIGUSR2 briqyardd`,
then `systemctl start briqyardd`); the e2e suite adds it on fc for its mirror section and takes
it out after.

`hack/vm.sh install` also lays out what `hack/fleet-smoke.sh` upgrades the VM's own host to
(ADR 0027): this build's binaries under a release's names in `/var/lib/briqyard-fleet/release`
(`file://` for `--release`), and the fleet's SSH key (`/etc/briqyard/fleet_ssh_key`, made once)
in root's `authorized_keys`, so the fleet runs the bootstrap script on its own VM over SSH. The
version a build says is `<version>+<commit>` of the checkout it was built from (`git` in the VM
reads the mount; uncommitted changes say their HEAD's commit).

### Two hosts on the Mac

A second VM is a second host, so the fleet's placement, forwarding and host-down path run
for real. Lima's `vzNAT` network isolates each VM (VMs reach the Mac at 192.168.64.1, not each
other; `socket_vmnet` would fix that but needs root), so the VMs talk through ports the Mac
forwards on every interface: in `~/.lima/fc/lima.yaml`, before `vmType: vz`,

```yaml
portForwards:
- {guestPort: 7420, hostIP: 0.0.0.0, hostPort: 7420}
- {guestPort: 7430, hostIP: 0.0.0.0, hostPort: 7430}
networks:
- vzNAT: true
```

then `limactl stop fc && limactl start fc`. The second VM, with the daemon's port forwarded as
27420 the same way, is installed from the binaries `hack/vm.sh` built (copied out with
`limactl copy` into `bin/`) by the bootstrap script, and registers with the fleet, which takes
a registration only for a host it expects: the `fc2` entry in `hack/fleet.dev.yaml` (its
address and token). fc2's daemon binds loopback, so it serves plain HTTP and the fleet pins no
certificate for it; fc's dev configs say `api_tls: false` and `tls: off` (ADR 0020), so the
suites stay on `http://`. `hack/vm.sh install` copies the fleet's config every time and the
daemon's only when none is there: after a change, copy it by hand and restart the unit. Then

```bash
limactl start --name=fc2 --vm-type=vz --nested-virt --cpus=2 --memory=8 --disk=30 --network=vzNAT template://ubuntu
limactl shell fc2 sudo bash -c 'cd '"$PWD"' && BRIQYARD_POOL_FILE_GB=15 BRIQYARD_TOKEN=fc2-token \
  FLEET_URL=http://192.168.64.1:7430 ADVERTISE=http://192.168.64.1:27420 bash hack/bootstrap-host.sh'
cargo build --release -p briqyard   # the CLI, on the Mac
PATH=target/release:$PATH BRIQYARD_URL=http://127.0.0.1:7430 \
  SECOND_HOST_STOP="limactl shell fc2 sudo systemctl stop briqyardd" \
  SECOND_HOST_START="limactl shell fc2 sudo systemctl start briqyardd" \
  SECOND_HOST_SH="limactl shell fc2 sudo" bash hack/fleet-two-hosts.sh
```

Without the three variables the run is partial: the sections it leaves out are named in the summary
(`NOT A FULL RUN, skipped: …`) and the status is not 0 (`ALLOW_SKIPPED=1` accepts it). A suite that
ends before its last check says `ENDED EARLY` and exits non-zero.

Run it once the fleet lists fc's host empty: right after another suite, the fleet still counts
what fc held, and placement puts the namespaces the other way round. A VM that dies with Lima's
`VirtualMachineStateError` and a `com.apple.Virtualization.VirtualMachine` report in
`~/Library/Logs/DiagnosticReports` (an assertion in the Hypervisor framework's
`VcpuStateManager::set_pstate`) is macOS's nested virtualization failing, not the guest:
`limactl stop fc2 && limactl start fc2`, and the daemon takes its key from the fleet again.

### fc2 as a real host

fc2 has two interfaces (`lima0`, the default route, and `eth0`), so it stands in for an OVH
server when a bootstrap change needs exercising (ADR 0028). Under the lock, fc2's own host
parked first (`systemctl stop briqyardd`, `zpool export byard`, its empty mountpoints under
`/byard` removed, which `zpool create` will not mount over, `/var/lib/briqyard` and
`/etc/briqyard` moved aside), as root on fc2:

```bash
truncate -s 14G /srv/byt/disk0.img; truncate -s 12G /srv/byt/disk1.img
D0=$(losetup -fP --show /srv/byt/disk0.img); D1=$(losetup -fP --show /srv/byt/disk1.img)
sgdisk -n 1:0:+2G "$D0"; partx -u "$D0"; mkfs.ext4 -q "${D0}p1"; mount "${D0}p1" /mnt/byt-os   # the "OS"
ip link add byvrack0 type dummy && ip link set byvrack0 up                                  # the "vRack"
ssh-keygen -q -t ed25519 -N '' -f /etc/byt-fleet/key && cat /etc/byt-fleet/key.pub >> /root/.ssh/authorized_keys
ln -sfn "$PWD/bin" /root/bin       # the binaries hack/vm.sh built, copied out of fc's target-<tree>
```

A fleet on fc2 itself (`listen: 0.0.0.0:7431` and `tls: off`, the token alone as in `hack/fleet.dev.yaml`: on loopback with no proxy in front, every host call would be refused for want of a caller address; `bootstrap`: `enabled`, `ssh_key:
/etc/byt-fleet/key`, `pool_device: $D0,$D1`, `fleet_url: http://127.0.0.1:7431`,
`private_network: 10.99.0.0/24`, `private_interface: byvrack0`, `allowed_clients`), then
`briqyard host add 192.168.64.2 --address 10.99.0.2`: the fleet bootstraps fc2 over SSH as it
would an OVH server (the free space of `$D0` mirrored with `$D1`, `10.99.0.2` on `byvrack0`,
`lima0` closed but for SSH, both keys pinned), and `hack/e2e.sh` runs on fc2 against
`https://10.99.0.2:7420` with the token and the fingerprint, with `backup.store` and at most
`capacity.memory_mb: 4096` added (fc2 has 6 GB and no swap: more overcommit hangs it). Undo it all after (the firewall
unit and table, the netplan file, the dummy, the pool, the loops, the ARC cap), and put fc2's
host back (`zpool import -d /var/lib/briqyard byard`).

An edge beside it (ADR 0028) is exercised the same way: `hack/bootstrap-host.sh` run on fc2
directly (a file pool, `PRIVATE_ADDRESS` on `byvrack0`, `PUBLIC_TCP_PORTS` the edge's), then
the edge's own bootstrap with dummy secrets, its image built on the Mac and copied in
(`docker save`, `limactl copy`), started with a certificate from a file and a static endpoint
on the host's ingress, and `hack/e2e.sh` on `https://10.99.0.2:7420` beside it. Undo it as above,
plus `apt-get purge docker.io` and the edge's files.

## In a briq kvm sandbox

The suites run in a `kvm-sandbox` briq (`xlarge`: 8 vCPUs, 16 GB, 40 GB at `/work`) on an x86_64 host that serves the `nested` class (ADR 0088). No Lima, no Mac. In the sandbox, as root:

```bash
cd /work
git clone --depth 1 https://github.com/briq-cloud/briqyard src
cp src/hack/native-ci-nested-inner.sh inner.sh
B=https://github.com/briq-cloud/briqyard/releases/download/v0.1.21
curl -fsSL "$B/SHA256SUMS-x86_64" -o sums
curl -fsSL "$B/firecracker-checked-linux-x86_64.tar.gz" -o fc-bundle.tgz
D=$(awk '$2 == "firecracker-checked-linux-x86_64.tar.gz" {print $1}' sums)
echo "$D  fc-bundle.tgz" | sha256sum -c -
echo "BUNDLE_SHA256=$D" > inner.env
```

Then one stage at a time, detached, so that a command's own limit does not end it. Each leaves `/work/logs/STAGE.log` and `/work/logs/STAGE.rc`:

```bash
setsid bash /work/inner.sh run build > /dev/null 2>&1 < /dev/null &
```

| Stage | What it does | Result, 2026-11-05, source `1d3e76c7`, AMD EPYC, one level of nesting, to within 15 s |
|---|---|---|
| `build` | release workspace and the musl init | 95 s, from nothing |
| `systemd` | systemd as PID 1 of namespaces of its own, for the units and the startup barrier (ADR 0068) | 15 s |
| `host` | `hack/bootstrap-host.sh`, `hack/install-dev.sh`, `briqyardd` under its unit | 15 s |
| `fleet` | `hack/fleet-smoke.sh` | 33 passed, 61 s |
| `cargotest` | `cargo test --workspace` and the init's root tests | 1434 passed, 197 s |
| `e2e` | `hack/e2e.sh` | 294 passed, 561 s |

`hack/native-ci-more.sh stress` passed 635 of 635 checks with no invariant break in 501 s, `alerts` 45 checks in 880 s and `qualification` 134 in 611 s; `monitoring` passed its 18 and 9 checks in 455 s at 4 vCPUs on 2026-11-04. Run them inside the namespaces with `nsenter -t "$(cat /work/logs/systemd.pid)" -a`, with `capacity` raised to `memory_mb: 12288, vcpus: 24` as in `hack/native-ci.sh`, `RUNNER_ENVIRONMENT=github-hosted` for the script's guard, and each on a fresh host: `monitoring` leaves a second host in `fleet.yaml`. `fleet-two-hosts` and `fleet-restore` need a second host: they stay on `fc` and `fc2` and on the hosted two-hosts job.

- **Not on a hosted runner:** the `native nested` workflow adds a level of virtualization. There a guest took 17 s to start and `e2e` stopped after an hour at 262 ok, 4 failed. It rehearses the install path, by hand; it is not the acceptance.
- **A guest boots cold every time:** a machine of the class has no memory snapshot, so the sandbox's own sleep ends its daemons and guests.
- **`/` is shared in the namespaces:** systemd leaves it private in a container. A sandboxed unit (the mirror) would then keep a copy of a machine's mount, and its destroy answers `dataset is busy`.

## Tests

Every test and suite ends what it starts, however it ends (ADR 0049):

| | On a failure, a panic, a timeout, Ctrl-C or a killed parent |
|---|---|
| a test binary | exits within a second of its parent (`cargo test` killed), and after 6 minutes at most (`briqyard-testing`, installed in each crate) |
| the fake `zfs`, `udevadm`, `zvol_id` | a held one ends with its test (its hold goes with the temp dir) or its parent (`kill -0 "$PPID"`) |
| the stand-in servers | the CLI's and fleet's test clients time out after 10 s; the Firecracker and vsock stand-ins give up after 10 s |
| each shell suite | one trap on EXIT, INT, TERM, HUP: ends the shell's children by pid (`pkill -P $$`: sessions, watches, `logs -f`, their `sleep 600`), starts again a daemon it stopped (fc's, fc2's), undrains the hosts it drained, puts back the config, key and registry it moved, destroys its machines and namespaces |
| `hack/stress.py` | SIGTERM and SIGHUP as Ctrl-C; a `finally` destroys what a failed or interrupted round left |

- `cargo test --workspace`: unit tests, which run anywhere (extraction and whiteouts on Linux, DNS
  packets, the guest protocol, address allocation, the store, the configuration, the ZFS
  backend against a fake `zfs`, `udevadm` and `zvol_id` (a device per volume through renames;
  links udev left wrong, or never made, mended; a wedged udev ending the wait on time; a command
  running past its time stalled; ADR 0046), the Firecracker and guest clients against in-test
  sockets,
  the config drive, restart and sleep decisions, and the manager's transitions through a
  harness over a temp directory, the same fake `zfs` and a mock host (`Vmm`, `Guest`,
  `Net`; ADR 0010): create to running, boot failures, start against destroy, starts past
  capacity, stop and suspend, a caller that hangs up, crash recovery, the orphan sweep,
  the sleeper's tick, the init's exit report and its reason for a program it could not start,
  fork snapshots freed, a machine moved into another namespace (a rename with the address kept,
  a join with a new address and moved counters, a refusal changing nothing, a rename cut short)
  and a fork into one, backups (the schedule due
  and not before, at most `at_once`, one per machine, a machine with no process skipped while
  unchanged, retention and its restores, delete and `chain`, a failure and its backoff, a
  refused store leaving nothing, a destroyed machine's held, counted and expired, a backup racing
  a destroy answered 404), the namespace's gateway
  (booted once by what needs it, its failure named, slept by the tick, kept while in use),
  usage (hours split, counter resets, suspended and stopped machines, traffic on its machine,
  closed hours, a restart, retention, a destroyed machine, the route's range), egress limits
  (the host's under a machine's own, set at start, swapped on PATCH, withdrawn at stop and
  destroy, none for `via` and `none`, rendered at daemon start, drops in the view and usage), the API's TLS
  (the certificate made once, the pinned verifier against a loopback server, the fleet
  forwarding to a stub daemon over TLS, the heartbeat checked against the pin), events and
  versions (each transition's event and reason, a boot and a start failure, an exit and its
  restart, suspend and resume, the gateway, PATCH, a stale `If-Match`, the seq past the
  records at load, the route's pages, watch and 410; the log itself: seqs across a restart, a
  torn line, retention counting lines, a watch's backlog, lag, bookmark and shutdown; repeats
  folded (ADR 0047): a use's at its window's end, a change logging them first, a namespace's
  refusal, the shutdown's, flips taking a seq with no line and the last line the machine's
  state, a due flip leaving uses in their window, a cursor in a gap after retention; a flapping
  readiness probe whose version is on disk once readable, a stale `If-Match` refused, the
  tick's line its version, the tick leaving a machine in a transition alone and never writing
  a destroyed record back), metrics and
  conditions (the exposition of machines in every state checked line by line and against the
  format, the daemon's resident memory read, no probe per scrape, conditions turning true and
  clearing with their events, a stuck
  `zfs` command as `storage_stalled` until it exits, a pool
  that cannot be read, image removal under disk pressure oldest unused first, `top` from two
  ticks, the console rotated while two tasks write with no line lost, logs across the rotated
  file, placement and creates refused on a host under pressure), the ingress closing a removed
  endpoint's listener after it missed the event and opening none for one already gone, probes (readiness and
  its events, `/wait` for ready and its `not_ready`, a startup failure that fails the boot and
  one that is a crash, liveness under `on-failure` and `no`, the backoff, its reset and
  `crash_loop`, the ingress waiting for a woken machine, the host's turns, a PATCH on a running
  machine, the gateway waited for ready, an adopted machine, adopted machines' first probes
  spread over their period on a paused clock, a slow probe keeping its period; the HTTP client
  and the TCP connect against loopback servers), changes at the next boot (a PATCH on a running machine
  left pending with its events and `If-Match`, applied by a restart into the config drive, a
  new image's root disk cloned again with the volume untouched and a fork promoted, the root
  made from the cache's image and only once no backup runs, a promoted fork backed up whole
  despite its source's snapshots, a new size reserved at the start and refused past the host, a
  memory snapshot dropped by what it holds and kept for ports, an image that cannot be pulled
  failing the boot with the change kept, create and PATCH refusing a bad spec in the same
  words), labels, quotas and logs follow (a listing by labels, the quota at create, fork,
  start and the gateway with its message and event, its use; a follow from the start and
  from a cursor, across rotations, ending at the destroy, its heartbeat and shutdown;
  placement by region and the cross-region refusal through stub hosts in two regions), join tokens (reuse and its count, calls at once all counted, expiry and `ttl 0`, revoke, one answer for every refusal, only the address the call came from, the certificate pinned at the first heartbeat, no secret in the registry file or a listing; ADR 0059), disk
  limits (the host's per vCPU under a machine's own at boot, a new size's at the next boot, a
  live change and a refused one, a stopped machine's at its start, the drive and metrics
  requests Firecracker gets, metrics lines added per machine across boots, the jail's
  `cpu.weight`), snapshots and restore (ADR 0031: named, both disks at one instant, deleted by
  name; a restore that swaps the disk, a newer snapshot and a fork kept on the retired disk, and
  back again with nothing retired left; a deleted snapshot a retired disk hangs from freed with
  it; a fork's destroy freeing the retired disk it held; a source destroyed under a fork of its
  retired disk; a backup after a restore continuing from an ancestor, or whole, and restorable;
  `If-Match` and a stopped machine left stopped; a restore cut short finished by the daemon and
  by a start; a snapshot with memory resumed while the spec is the same, cold after a change; a
  new image dropping the snapshots' root halves; a wake during a stop; a restore booting the new
  disk when udev dropped every event), the
  pool's key (an unencrypted pool refused, a loaded key left alone, loaded from a file and from
  a stub fleet as the host, each failed try saying why without the key, the wait ended by a
  stop; `load-key` with the key on stdin; a filesystem never mounted over files; the fleet's
  key route: made at the first ask, the same after, one per host, refused to any other token
  or address, written `0600` before it is answered, in no listing, no longer the host's once
  it is forgotten but kept for its backups, served by its id to the host a restore was forwarded to, once, for that restore
  only, refused to another host, past its deadline, with no restore open and for an unknown id
  (ADR 0035), a host's own by its id at any ask, by the fleet and from the daemon's source
  (ADR 0045); a backup refused under a key that is not the pool's; a backup raw under its key's id with its record sealed (the env in
  no object, a sealed spec that does not open moved to another record), a restore opening it
  with the key of that id and giving its disks the pool's, the key file's own or the fleet's,
  refused with no fleet to ask; a backup in clear restored with no key, the next one whole; a
  registry's backup: written sealed and only on a change, read back with its identity and no
  other, a key served only once the store holds it; a
  registry that does not parse refused, never read as empty, and fields it does not know
  written back; a host call from another address than its record's refused unless behind
  `tls: off`; a key whose write failed taken back, never served; a keyed host forgotten only by
  force; a drained host never forgotten, a retiring one once empty; the registry written by
  300 writers at once, every read of the file parsing and the last write holding every change,
  64 creates at once all in it, a machine the host made answered when the write after it fails
  (ADR 0043); a create's hold given back when the host refuses and when its caller hangs up,
  counted once by a report that lists it and by its hold until one does, ADR 0214, a destroy's room back at
  its answer (ADR 0044); a
  destroyed machine's backup deleted on the host that holds it, a namespace's backups listed from
  every host (ADR 0045); a delete with a query dropping the index entry), upgrades (the init's and
  the VMM's versions recorded at boot, a snapshot of another VMM booted cold, a hand-over that
  waits for a stop to settle, touches no machine and lets no transition begin, the adoption
  after it with `gone` apart from `stopped`, the daemon's start booting again what the host
  stopped within its window, a record keeping a newer daemon's fields, an old init's unknown op
  named, old and new wire shapes decoding, the fleet's refusals, its wait for a new start and
  its end states, drain apart from retire), capacity signals (ADR 0042: each refusal counted by
  what ran out and its region, hosts under a condition named by it, a pinned namespace's host
  under pressure, a region no host is in; the room of the hosts that take a namespace, drained,
  down and pressured ones left out; the fleet's `/metrics` against the format, and its
  token). What still needs the host: a namespace's first create (its bridge and
  the DNS listener on the gateway), a volume (`mkfs.ext4`), the jailer, real `zfs send` and
  `receive`, an image pull and its event, the API handlers; those stay with the e2e suite).
- `hack/e2e.sh`: the end-to-end suite against a running daemon: boot, exec, raw files above the JSON/frame bounds, atomic file replacement and safe paths, a create
  answered at once (ADR 0048: 201 `creating`, running after its pull, `pulling` then `created`,
  sent again a 409 with the first, an image on the host, a pull that fails `pull_failed`), image
  layers (busybox's hard links, Debian's merged `/usr`), an image's user with a supplementary
  group (running, its uid, gid and groups), a program that cannot start (its `/wait` 409
  `boot_failed` with the init's reason), DNS,
  egress, namespace isolation, stop and start, exit codes, Postgres on a volume, an endpoint,
  sleep on idle, wake on connect, a fork, suspend and resume, the HTTP ingress (two `Host` lines
  refused, an absolute-form target routed by its authority and refused when `Host` names
  another), a daemon crash,
  backups to a directory store and a restore, egress policies (`via` a gateway machine, `none`,
  back to `open`), a namespace gateway (a forward proxy its consumer's start boots, HTTPS through
  it and nothing around it, stopped by the sleeper, gone with the namespace), iron-proxy as a namespace
  gateway (a stock image with its config and CA as boot files: a header injected and a proxy
  token swapped on the way to a sibling's HTTPS echo, a request without the token and a host off
  its list refused, no secret in the consumer), egress limits (port
  25 refused at once while 443 connects, 6 connections a minute then the 7th dropped, lifted
  live, drops shown, a download capped at 2 Mbit/s), usage (running seconds, internet and
  ingress bytes, a stopped machine's disk hours), events (a watch from before a stop gets it,
  a stale `If-Match` refused, `describe`, the reasons in order, a cursor past the log
  refused, a quiet watch's bookmark past its cursor), metrics (a running machine's CPU and state series, `top` lists it with rates after
  two ticks, no condition true on a healthy host), probes (an HTTP readiness probe: not ready, then
  ready and its event, `wait`; an exec liveness probe that fails: `liveness_failed`, restarted,
  running again; a readiness probe flipping every 2 s: two lines, the version past them, the
  destroy logging the folded flips with their count), backups on a schedule (every second backup whole and a kept one's base kept,
  a base not deleted alone, the oldest kept restored from its chain, retention down to 2, its
  event, a destroyed machine's backups listed then deleted with their chain), changes at the
  next boot (env and a boot file set on a running Python server: pending, still the old values; `machine restart`: the new values and `applied`; a
  new image: Python 3.13, the volume's file kept), labels, a quota and a follow (`ls -l` selecting one machine, a
  refused selector, a second create refused 403 `quota` with its use and event, `logs -f`
  receiving a line printed after it began and ending at the destroy; the app and runtime views, ADR 0115, and a page of the newest lines with its cursor to the one before, ADR 0116: 6 checks), disk limits (a machine's
  own over the host's for 2 vCPUs; at 4 MB/s, 32 MiB written to the volume in 5 s or more and
  16 MiB read from the root disk in 2 s or more, with O_DIRECT; `cpu.weight` 200; lifted live;
  set while suspended and in force after the resume; throttling on `/metrics`), host ports (on
  the host, when its config lists `network.host_ports`: one reached from a machine with egress,
  dropped for `none` and `via`, the API dropped), snapshots (files on the volume and the root
  disk back after a restore, a running machine booted again, a fork made after the snapshot
  still working, a backup after the restore continuing from the one before the snapshot and
  restoring to the machine's content, the newer snapshot restored and the next backup whole, a
  snapshot with memory resumed with `/tmp` and the uptime kept, and its disk the snapshot's
  after a cold boot), encryption at rest (the pool and every dataset under it encrypted,
  records, runs, images and jails on it, the key in none of the daemon's files nor its log; the daemon stopped and the pool locked as a reboot leaves
  it: without its key file no API and the reason logged, the file back and it starts, a machine
  of before runs again), exec sessions (`-i` streaming stdin, stderr apart and the code; `-it`
  driven by `hack/exec-tty.py`: a terminal of the size sent, a resize followed, the exit code;
  the client's close hanging up a tty command and killing a piped one; the `session_opened`
  event; a machine with a session open kept awake past its window, asleep once it closed),
  versions and a hand-over (status and the init say the build, `vmm_version` the host's;
  SIGUSR2 then a start: still running, adopted, no second boot; a stop then a start: running
  again unasked, resumed), a registry mirror (a pull through fc's Zot, the mirror then holding
  the digest; with Zot stopped, the same image and digest from Docker Hub and the fallback
  logged), raw backups (ADR 0035: the record names the key's id, never the key; no plaintext
  marker of a file or the env in the stream or the record, while the same snapshot sent in
  clear shows it; a raw restore with the marker back and its disk on the pool's key; a backup
  in clear, as made before, restored), Firecracker 1.17 (256 MiB deleted on a volume and on a
  root disk given back to the pool, exec after a bare pause and resume), a volume grown (ADR
  0040: the disk at once, the running guest's filesystem unchanged, the same size no change, a
  smaller one refused, a suspended machine's start cold, the filesystem filling the disk, the
  data kept, the next backup incremental and its restore at the grown size), a hand-over
  through systemd's store (ADR 0051: a connection held across it ends whole, the new ones made
  during it all answered, the gap logged; with a unit that has a store, and python3), a move
  into another namespace and a fork into one (ADR 0056: a rename with the address, the
  uptime marker and the disk kept; into a namespace that exists a new address, a boot and the
  neighbour reached by name; a `moved` event in each namespace; the fork on a network of its own
  with its source's disk), runtime classes (ADR 0088: the status lists them, an unknown class is refused by name, the default class shown; where the daemon serves `nested`, 9 more: `/dev/kvm` and `vmx|svm` in the guest, no paravirtual spinlock wake-ups (ADR 0206), its modules mounted read-only, a memory snapshot refused, a suspend a plain stop, a cold wake, a fork in the class). 317 checks when the first crash control detects loss (with `psql`, an active mirror, a directory store and a key file, without the `nested` class or the seals), up to 4 additional timed trials; 313 without host ports, 314 without `psql`; 5 fewer with a store that is not a directory (the raw-backups section
  reads the store's files), 3 fewer on a host keyed by the fleet (`storage.key: fleet`: the
  key file's checks).
  Against a real host: `BRIQYARD_URL`, `BRIQYARD_TOKEN`, `BRIQYARD_TLS_FINGERPRINT` (its curl
  calls pin the certificate as the CLI does), `BRIQYARD_INGRESS` (default the API's address,
  port 8080), run on the host (`OPERATIONS.md`, "First OVH host", step 7). The mirror section
  runs only where a `briqyard-mirror` unit is active: on a host without one, 5 checks fewer.
- `hack/fleet-smoke.sh`: the same flow through a fleet (`hack/fleet.dev.yaml` fronts the local
  daemon in the VM), the capacity signals on `/metrics` (ADR 0042), an exec session and a tty
  relayed, drain and undrain, and a `host upgrade` of the VM's own host to this build with a
  machine running (back `ready`, a new start of this version that adopted it, the machine
  answering, never booted again), a volume's growth forwarded, a namespace's watch streamed with
  its bookmark. 33 checks. With `BRIQYARD_TOKEN`
  against a real fleet: it drains only the dev fleet's host `local`, so it leaves real hosts
  alone (21 checks then: `/metrics` refused without a token over `https://`;
  `BRIQYARD_METRICS_TOKEN` when the fleet has a `metrics_token`).
- `hack/native-ci-upgrade.sh`: after an unarmed rollback succeeds and the candidate returns,
  three checks cover the candidate's stopped-move reader and, for a retained binary without one,
  refusal before activation and continuity of an unrelated endpoint. The probe creates and
  removes only its own reader marker. It does not start or settle a move.
- `hack/native-stopped-move-reader.sh`: nine common checks on the disposable upgrade and two-host
  runners, with one daemon enrolled during the fixture. A normal host-stopped machine starts
  on recovery; the same generation with source custody cannot start. The reader preserves
  source and recordless target root and data backing, reaps only exact private parents,
  and leaves ordinary workloads usable after test-owned custody is removed. An upgrade
  run reports `Stopped move native reader` after the fixture and its cleanup succeed.
  The authenticated upgrade adds two checks: it refuses a subnet before its TCP receipts and
  a TCP receipt while one port is busy, then settles both. After restart, exact replay leaves
  the reissued subnet and both listening ports alone. `Stopped move private receipts` confirms
  these checks and cleanup. A third upgrade-only check puts an ordinary TCP endpoint into
  source custody before restart. The exact socket stays with PID 1 without serving traffic,
  while a distinct unused socket leaves the store. `Stopped move held listener` confirms
  that check and cleanup. These checks do not exercise held-listener withdrawal, relocation,
  or a two-host survivor settlement.
- `hack/native-mixed-authority.py`: after upgrade continuity checks and workload cleanup, the runner exercises the selected
  candidate standalone authority against the published source daemon, using the
  existing scoped driver. The safe receipt verifies running executable digests,
  driver/source binding and restored daemon configuration. The runner reactivates checksum-verified source assets and finishes on that source
  daemon. Exact-artifact sealed-sibling checks run before source reactivation and retain
  their candidate binary and configuration checks. Source refusal fails qualification. Retained protection is never deleted;
  its legacy restart drain is at least 60 seconds. Source reactivation and total
  fixture durations are reported separately from clean-upgrade outage bounds. It excludes renewable callbacks and
  higher-level gateway traffic. Failure artifacts retain only bounded fixed phases
  and allowlisted refusal categories. Nine offline regressions:
  `python3 -m unittest discover -s hack -p test_native_mixed_authority.py`.
- `hack/native-mixed-contract.py`: before upgrading the daemon, the disposable upgrade
  runner sends real requests through the candidate fleet to the previous daemon.
  It checks raw/default and explicit sizes (128 MiB to 16 GiB, 250 to 8000 CPU millis),
  CPU defaults, omitted/zero/2 GiB volumes, default/nested class handling, named init
  inheritance when advertised, registered source discovery, and stop/start.
  The 16 GiB request must refuse for capacity; an 8 GiB request may be accepted or
  refuse for capacity on this small fixture. Acceptance does not qualify guest boot.
  Before any contract request, source binaries must match the previous release and
  candidate fleet/CLI binaries must match the candidate checksum manifest and files.
  Running daemon/fleet executable hashes must match their installed binaries; the
  fleet hash must change while daemon and configuration hashes stay fixed.
  Both APIs authenticate before the source baseline is captured. Placement admission
  checks gateway/consumer requirements on the existing namespace, matching gateway
  and consumer dispatch, conflicting bodies/regions, cancellation, and individual
  every size above, omitted/zero/2 GiB volume, omitted/default/nested class and
  advertised-profile changes, each from a valid baseline. Admission requires a size:
  omitted/empty sizes return 422 (including plain-text extractor responses); zero
  sizes return 400 `invalid`. Its zero-volume estimate is accepted; direct create
  still refuses a zero-volume disk. Paired admission includes the gateway's memory
  and per-VMM overhead; 16 GiB must refuse, while 8 GiB may refuse for capacity.
  An unavailable class/profile
  on this pinned namespace must refuse with capacity. An authenticated seed admission
  dispatches the existing sealed seed with its actual generation and registered host.
  Separate consumer-only admissions dispatch 250 CPU millis, a 2 GiB volume with
  500 CPU millis, and a nested guest with a 2 GiB volume when enabled. Each first
  refuses changed CPU, memory, volume and class with 409, then dispatches once with
  matching resources and waits for running; the nested case checks guest KVM.
  Four offline regressions in `test_native_mixed_dispatch.py` check these bindings,
  unexpected mismatch acceptance, lost replies without replay and disabled nested coverage.
  A sealed init template refuses a foreign namespace with 400 `invalid`. Cleanup owns
  that unique namespace only after checking its absence, and deletes machines only by
  exact namespace, name, qualification metadata and recorded ID. Gateway/consumer
  dispatch then serves real local HTTP traffic: strict consumers reach their gateway
  and time out on a healthy sibling; explicit sibling opt-in reaches that server and
  the gateway, while a healthy foreign namespace server remains unreachable. Servers
  use the immutable Python image from `qualify.sh` and readiness probes; wget uses
  that suite's four-second timeout with a healthy control, with no external target.
  A pending admission reserves the remaining physical memory without booting guests.
  Another admission must refuse for capacity; cancellation must allow a new small
  admission. The advertised versioned memory policy supplies the per-VMM allowance.
  Independent holds also check aggregate accounting: a gateway/consumer pair reserves
  128/256 MB, and another consumer reserves 512 MB, plus 256 MB per machine. Cancelling
  the pair must preserve the other consumer's charge through a fresh heartbeat.
  Dispatching that survivor must replace its hold exactly once; another fresh heartbeat
  and deletion must return usage to baseline. Each observation records expected/actual
  memory and whether a new heartbeat was observed. This checks externally visible charges,
  not serialization of individual ledger holds.
  Physical admission then fills the remaining accounted memory with one owned sleeping
  VM, including its 256 MB overhead. The host must report `memory_pressure`, and a
  create in its bound namespace must refuse specifically for that condition. Deleting
  only the owned fill VM must clear the condition and permit another small create.
  Existing upgrade controls remain running; this measures committed memory, not RSS.
  An attempted zero-desired warm pool refuses with 409 `capability_unsupported` while
  the host advertises no warm profile. The fixture leaves `templates.warm_pools` off,
  so supported warm claims remain unqualified. Cleanup audits the bounded persisted
  ledger for exact run-owned pending admissions. Every mutation records its intent
  before its single submission; creates and dispatches are never replayed. A lost
  create answer leaves cleanup `unconfirmed`, even if a discovered owned ID is deleted.
  A new namespace is deleted only after its owned machines are gone, its list is empty,
  and no submission in it remains uncertain.
  `native-logs/mixed-contract.json` retains bounded requests, response fields, binary
  versions/hashes, configuration hashes and explicit gaps. It contains no configuration,
  credentials, error text or guest output. Denial probes retain only a fixed refusal
  classification; unexpected success, unreachable targets and other errors still fail
  the timeout-only isolation predicate. This single-host check does not qualify
  multi-host authority, interruption or rollback. Exact-artifact runs additionally require
  direct and admitted nested guests to execute with `/dev/kvm`, virtualization flags and
  read-only modules; PR-built default-only runs retain the nested gap (ADR 0107). Disk pressure remains unqualified because the fixture retains its protected volume. Boot-pressure
  spill also remains unqualified: this fixture has one host and no controlled boot
  queue or second region. These gaps remain explicit in the receipt.
  Offline transport, identity, ordering and uncertainty tests do not qualify a native host.
- `hack/native-clone-contract.py`: the disposable native-upgrade runner checks named
  init/service clones through the installed fleet and daemon (ADR 0140). It covers
  omitted/default/matching size inheritance, mismatched and invalid resource refusals,
  registered versus intrinsic host IDs, active memory origin and guest execution.
  It also drains the disposable fleet's only host: a cold create in an existing pinned
  namespace must execute, while a fresh namespace must be refused for capacity. Admission
  is restored on exit; an uncertain restoration is observed without resending it.
  Seventeen offline tests cover caller, CI selection and cleanup failure semantics; they do not qualify
  native behavior. The contract phase restores temporary configuration before rollback.
- `hack/native-mixed-two-host-contract.py`: the native-upgrade job routes requests through
  candidate fleet and CLI binaries to two daemons from the same previous published release.
  It checks region selection, existing namespace placement, running machines and exec, then
  checks unchanged daemon/process/configuration hashes and restores the one-host fixture.
  Seven offline tests cover routing, lost replies, CLI checks, capture bounds, artifact binding
  and preservation of the explicit plain-HTTP setting;
  they do not qualify native behavior. ADR 0107 records the remaining matrix gaps.
- `hack/upgrade-probe.sh`: traffic through a machine's TCP and HTTP endpoints and against both APIs
  while the fleet upgrades the VM's host and then restarts, each attempt counted `ok`, `refused`,
  `reset`, `timeout` or `failed` (`hack/upgrade-probe.py`; ADR 0051 keeps the numbers). A
  measure, not a suite: it prints counts and passes nothing.
- `hack/qualify.sh`: includes real-helper SIGKILL recovery, timeout endpoint availability,
  automatic restart and a SIGUSR2 drain control with bounded create acceptance (ADR 0102),
  a policy fork of a bound machine behind its own gateway through its parent's destroy and a
  daemon kill (ADR 0176), then chaos, isolation and OOM on a disposable host only (it kills every Firecracker and
  fills the pool); native CI job `qualification`. Recovery readiness requires a non-null
  current runtime observation and a successful protected machine list within 90 seconds;
  unrelated host conditions do not delay it. Failure ends dependent checks before cleanup
  and writes `recovery-readiness.json` under `QUAL_LOGS` for the native artifact upload.
  The bounded post-crash journal summary contains only fixed predicate hints, trusted source
  positions, errno enums, counts and explicit unknown/truncated fields. Hints do not prove
  an initiating predicate. What it covers and what needs real hardware: ADR 0095.
- `hack/older-runtime-journal-check.sh <ref>`: builds the source of an older runtime in a throwaway
  worktree and runs `hack/older-runtime/journal_v2_refused.rs` there: a v2 journal (the frozen
  `crates/briqyard-api/tests/fixtures/journal-log-v1`) is refused and left untouched (ADR 0175).
  Run it against the last release before the one that reads logs; the frozen fixture is rewritten
  only on purpose (`cargo test -p briqyard-api --features execution-admission --lib
  regenerate_the_journal_log_fixture -- --ignored`) and a new frame format is a new `f`. The
  journal log's kill tests (a child aborted mid-append at a page boundary, a child killed at random;
  a host admitting commands, killed or out of disk, which may admit none of them twice) are unit
  tests of `briqyard-api`: `cargo test -p briqyard-api --features execution-admission --lib log_`.
- `hack/stress.py` with `hack/stress-invariants.sh`: N namespaces through every feature in parallel,
  a daemon SIGKILL, then the races (a client that hangs up mid-create, a start and a
  snapshot's delete against a destroy, more starts at once than the host has memory for), host
  invariants between phases (ADR 0010; one is no record on disk the daemon does not hold).
  `--namespaces 6 --per-namespace 4 --rounds 2 --crash`. `--churn N` then runs N cycles per namespace of
  create, files, an endpoint, a snapshot restored, a backup restored, a fork, suspend and
  resume, destroy, and reads the daemon's `process_resident_memory_bytes` until it stops dropping (every 5 s, 4 to 8 readings) once it has been idle
  12 s: the least is the cycle's floor. The fitted growth of the floors over cycles 2..N
  past `--rss-growth-mb` (40) is a break (ADR 0052); so is growth of the daemon's open files or
  threads past `--handle-growth` (2). The log prints the series and the slope (`hack/stress_trend.py`).
  CI runs 8 cycles. Through a
  fleet it needs `--invariants-url` (the daemon's), else the check is skipped and says so.
  The capacity race fails on missing start responses, worker or sampler errors, no valid
  sample, or interruption after the phase begins. Its maximum is sampled guest quota
  across the host, not continuous physical RAM usage.
  Against a daemon on TLS, the invariants' curl trusts the daemon's certificate with
  `CURL_CA_BUNDLE=<data_dir>/api-cert.pem`.
- `hack/chaos.py`: owners keep a machine each and a counter on its disks through writes, stops,
  restarts, forks, snapshots (a restore with memory read again after a cold boot) and backups,
  while racers stop, start, restart, snapshot and back up any machine at once. It fails on a
  counter that is not what it should be, or an answer a race does not explain. A write cut
  short by a stop (409 `not_running`) may have run: its owner reads it back once the machine
  runs. `--namespaces 4 --racers 4 --minutes 10`; `--backups` with a store; a fleet with `--url`.
- `hack/fleet-two-hosts.sh`: a fleet with two hosts: namespaces placed on different hosts, calls
  forwarded to each, a host that stops answering marked down with its namespace's calls refused
  (`host_down`) and its listings refused rather than partial unless `partial=true` asks (ADR 0114), while the other host goes on, and the host back;
  with `SECOND_HOST_SH`, its pool locked while it is down and back encrypted and unlocked with
  the fleet's key, the key on none of its files, in its log or in the fleet's host list; and a
  backup there (a directory store for the run when it has none): its key's id, no plaintext in
  its stream, restored through the fleet onto it, its disk on the host's pool key, and its own
  key served to it by its id with no restore forwarded (ADR 0045). The key is asked from the
  second host itself, as the fleet checks a host's calls by its address; and a move into a
  namespace on the other host (refused, the machine untouched; not supported yet) and a fork
  across hosts (refused into a namespace of the other host, on its source's host into a new
  one; ADR 0056); a policy fork's gateway refused while its source's host drains, nothing on
  the other (ADR 0176; fc2 needs `network.policy_forks: true`). 31 checks.
- `hack/fleet-restore.sh` (from the Mac, `FLEET_SH="limactl shell fc sudo" SECOND_HOST_SH="limactl
  shell fc2 sudo"`): the dev fleet backed up to `file:///var/lib/briqyard-fleet-backup` for the
  run (an identity in `/etc/briqyard/fleet-backup.key` on fc, development only), the backup
  sealed (no key, no token in it), a restore refused over a registry, the registry lost and
  restored `0600` with the same key for fc2, then fc2's pool locked and fc2 back with the key
  of the restored registry; the config and the registry put back. 10 checks.
- `hack/monitoring-check.sh` (in fc, as root, after `hack/install-monitoring.sh`, ADR 0054): the
  fleet's targets (one per host that may run a daemon, each through its relay, at the address
  asked), each ready host's metrics relayed, a down host 503, an unknown one 404; with
  `PROMETHEUS_URL`, every target scraped and up exactly when its host answers; with
  `GRAFANA_URL` and `GRAFANA_PASSWORD_FILE`, every query of the three dashboards returning data
  (`CHECK_HOST=local`). 18 checks with fc and fc2 and the stack installed. Changes
  nothing: start a few machines on `local` first so the per-machine panels have data.

Before the live monitoring checks, qualify the capacity and backup-failure expressions
with the already installed, checksum-verified Prometheus 3.15.1 tool (ADR 0054):

```bash
python3 hack/monitoring-alert-check.py --promtool /opt/briqyard-monitoring/prometheus/promtool
```

Requires Python 3 and PyYAML (`python3-yaml` on the native host). This runs
`promtool test rules hack/monitoring/alert-tests.yaml` after binding every fixture
expression and threshold to the Grafana source. The tool has a 30-second execution
timeout; a timeout is a failed check. No download or running service is needed.
The 25 synthetic scenarios have 43 expectations: CPU, memory and disk refusals,
pressure excluded, zero/first-sample baselines, window expiration, the first backup
failure and second unchanged sample, reset, stale/absent series and other event reasons,
and a region's memory over 35 % and over 60 % (each boundary, the sum of hosts and not
one loaded host, hosts of unequal size, regions apart, no series), and a host's available
memory under 8 GiB (fires and resolves, exactly 8 GiB, hosts apart, a stale probe).
Only fixed synthetic labels are used. The CPU case must fail with the old
`memory|disk` selector; the second backup observation must fail if `increase()` takes
precedence over the no-baseline branch. `--check-source` checks binding alone (also in
CI); it does not execute PromQL. On a Mac without PyYAML or the pinned promtool, run the
expression checks on the native monitoring host. These query tests do not qualify
Grafana firing/resolution, operator notification delivery or physical saturation;
those remain separate live checks.

### Fuzzing

`fuzz/` holds `cargo fuzz` targets for what an untrusted party writes (ADR 0033): its own
workspace, nightly only, never run by `cargo test --workspace` or CI (CI checks they build).

| Target | Input |
|---|---|
| `guest_frames` | what an init sends over vsock: exec output to its exit, the exit report, an answer |
| `session_input` | an exec session's query and its client messages |
| `layer_extract` | an image layer's tar entries (any name, type, link), extracted into a root; nothing may change beside it or its parent, nothing outside get a link |
| `dns_query` | a guest's DNS query; every answer must parse back with the query's id and question |
| `ingress_head` | a public request head at the HTTP ingress; past 64 KiB never more to read |

In the VM, as the Lima user (never root: `layer_extract` writes and removes files). The
mount is read-only and `cargo fuzz run` writes into `fuzz/`, so build with cargo-fuzz and run
the binaries with the build, corpus and crashes in `$HOME`:

```bash
rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz
cd fuzz
CARGO_TARGET_DIR=$HOME/target-fuzz cargo +nightly fuzz build
t=dns_query; mkdir -p $HOME/fuzz-corpus/$t $HOME/fuzz-artifacts/$t $HOME/fuzz-tmp
TMPDIR=$HOME/fuzz-tmp $HOME/target-fuzz/$(rustc -vV | sed -n 's/^host: //p')/release/$t \
  $HOME/fuzz-corpus/$t -max_total_time=600 -artifact_prefix=$HOME/fuzz-artifacts/$t/
```

A crash leaves its input in the artifact directory; the binary given that file replays it.
Every fix gets a unit test from that input. Last run in ADR 0033.

## Where a seed create's time goes

With `BRIQYARD_LOG=info,briqyardd::profile=debug`, the daemon logs how long each step of a
create took. `hack/profiling/create.py` creates from a sandbox seed, one at a time or many at
once, and prints p50 and p95 per step. It creates and destroys machines: run it on a
disposable host whose `templates.sandbox_recipes` list the image and size.

The same target breaks down a suspended start. Within `process_start`, `vmm_api_probe`
records each Firecracker API request and `vmm_api_retry` records each wait between probes.
Within `ready`, `wake_first_pong` ends at the first valid answer and `wake_clock_refine`
covers optional repeat exchanges. `wake_vsock_connect`, `wake_clock_exchange` and the
retry spans show both stages' round trips and waits. These events contain a machine id
and duration, not socket paths, payloads or clock values. Check for the `resumed` event
before counting a start: a cold fallback is not a resume.

## Layout

```
crates/briqyard-api      the API types and the host–guest protocol (shared by everything)
crates/briqyardd         the daemon: config, state, zfs, netw (bridges, nft, dns), fc, image,
                         guestc (vsock client), machine (the manager), ingress, api
crates/briqyard-init     PID 1 inside the guest
crates/briqyard          the CLI
crates/briqyard-fleet    the orchestrator across hosts
crates/briqyard-objstore the object store (S3 or a directory), shared by the daemon and the fleet
api/openapi/         the API description, served at /v1/openapi.yaml
hack/                    dev VM, systemd units, dev configs, the shell suites, the stress driver
docs/adr                 every technical decision; docs/research the numbers behind them
```

### Namespace peer packet fixture

After building `cargo build -p briqyardd --example siblings-rules` on Linux, run
`sudo python3 hack/network-siblings.py target/debug/examples/siblings-rules`. It uses disposable
network namespaces and local endpoints; it needs iproute2, nftables and Python 3, changes no
host nft table and removes its own namespaces/processes on every exit. It also checks that a
machine switched to `none` receives nothing on a routed flow it opened earlier. Hold `hack/vm-lock.sh`
when running it in the shared development VM. The microVM suite also sources
`hack/e2e-siblings.sh` (14 checks, plus adoption when the daemon's unit is available). Run both
before pushing a network change. The normal workspace, fleet and stress gates still apply.

Local preparation for ADR 0064: macOS workspace tests passed **780**, with **3 ignored**;
all-target clippy and formatting passed. The packet fixture's rules generator built and
produced valid JSON. Linux packet, microVM, fleet and stress checks remain pending before
push; these native checks do not establish nft kernel semantics.

ADR 0064 follow-up adds barrier regressions for move allocation/rollback and source-counter
cleanup, capability checks for inherited restores, and bounded conntrack diagnostics with
kill/reap coverage. Each reviewed failure was reproduced before its fix; Linux network and
microVM gates remain required before push.

Native e2e adds one nft state check. It loads the production rules in a disposable
network namespace, then reads the old, removed and replaced egress map entry and
the per-tag counter memberships around the production attachment calls. It sends
no packets. To run it on Linux with sudo and nftables:

```sh
cargo build --locked -p briqyardd --example egress-nft-state
bash hack/egress-nft-state.sh "${CARGO_TARGET_DIR:-target}/debug/examples/egress-nft-state"
```

Revocation removes the address key and the attachment's own counter rows. A stale
map value might point at another active tag, so revocation leaves those rows alone.
Any orphaned rows disappear at the next nft table rebuild.

With `BRIQYARD_TEST_OLD_INIT` naming v0.2.33's init, as the native workflow does, e2e also runs `hack/e2e-old-init.sh`
(10 checks, [ADR 0217](adr/0217-clock-of-an-older-init.md)): a machine made with that init has the right time after a wake,
a daemon stop and start, a cold boot and, for its fork, a wake.

Native e2e additionally runs `hack/e2e-seals.sh` (42 checks, disposable CI host only): both sandbox seed disk shapes seal,
create siblings with distinct network identities and vsock nonces, execute their first commands,
check restored wall clocks and retain the source exec barrier. The volume-free source is then
stopped (ADR 0192): it gives back its reservation, its clones run on, new clones start from it
before and after a hand-over, and it is neither started nor deleted. The positive-DATA source supplies an observed recipe
for a test-only unbound catalog, validated by the installed configuration parser. Desired zero
restores the selected seed; warm acceptance requires the actual paused slot ID, unchanged
kernel process incarnation, credentials, boot identity and open root/DATA devices. It checks
the physical VMM memory ceiling, independent root and DATA budget refusal, exact replay, changed-body
conflict and bounded refill with independent DATA. Destination environment and boot files must
be visible to the first command exactly once. Cleanup drains the pool and destroys owned
namespaces before the conservative maintenance observation permits configuration restoration
and handover. A missing process/device observation fails; cold restore cannot pass a warm
claim. These added native gates require a native run; offline fixture tests do not qualify them.

Restoration failures print only fixed categories for configuration validation/copy,
previous incarnation, PID queries/change, signal, start, readiness and the outer timeout.
Restored readiness uses `briqyard status` with the original CLI authentication, including
an originally empty token. Its observation must carry a new nonempty incarnation and the
exact restored configuration identity. Recovery faults omit the observation and fail this
check. The pre-handover maintenance query still requires the fixture token.
Readiness exhaustion distinguishes query failure, query timeout and identity mismatch. The
90-second ownership drain and 10-second file restore bounds remain. Handover has one
128-second budget: 22 seconds for bounded preflight calls, the runtime's five-second admission
and 60-second shutdown, five seconds for PID observation, seven for start, 25 for readiness
and four for failure evidence. Command allowances include kill grace. Calls consume the
remaining phase budget; PID polling reserves restoration time and readiness never resets the
shared deadline.
After an attempted SIGUSR2, a failure also projects journal evidence from the recorded daemon
PID since that attempt. Only disposable CI reads it: at most 129 entries to detect a 128-entry
limit, 128 KiB and a three-second reader deadline (one-second kill grace). Exact structured
refusal reasons distinguish maintenance and compatibility; accepted shutdown, shutdown timeout
and completion remain separate. Missing, malformed, mismatched, conflicting or over-limit
evidence is unknown. Raw journal messages and errors are suppressed. Only the recorded PID is
signaled; these diagnostics never retry handover or relax restoration identity checks.
`python3 -m unittest hack/test_native_seals.py` exercises the exported Bash caller with offline,
authentication-aware command fakes. A fake clock covers accepted shutdown beyond 15 seconds,
including full preflight/admission/shutdown allowances, then restored readiness. Refusal,
expiry and configuration/incarnation mismatches still fail. These tests do not establish the
cause of a native failure or qualify native handover.

The init root-only `--ignored run_as` filter includes loopback ext4 sync, freeze rollback, thaw, deadline and connection-close tests (ADR 0092).

ADR 0092 checks achieved consistency and two timed unsynced 27-byte regressions
(snapshot restore and running-source disk fork), plus up to five crash opt-out controls.
Copy completion must be within one second; a slower trial is inconclusive and fails.
At least one crash control must lose bytes; the summary counts include each timed trial.
`hack/measure-freeze.sh`, dispatched with native workflow input `measure_freeze=true`,
records relative latency and stalls on shared hosted x86_64; its artifacts include all raw samples.

`BRIQYARD_TEST_SERVICE=1 hack/service-template.sh e2e` (ADR 0127, disposable host only) turns on
`templates.service_ready` and runs `hack/service_template.py`: seal refusal with an open socket, seal, three clones with
distinct identity, template deletion fencing, and a resume failure that quarantines one clone. `... bench` times cold
start against clone on a busybox fixture (interleaved, p50 and max) and eight simultaneous clones. Its checks are not
in the `e2e.sh` counts.
`... qualify [--clones N] [--age-seconds S] [--sequential] [--memory-mb M] [--allow-unsupported]` (default 3 clones, 2 to 64; template aged 30 s, at least 5; 512 MB) is the
check behind ADR 0127's VMGenID, MAC and clock gate: it seals one template, starts the clones together (`--sequential` for one
by one; `--clones 8` is the simultaneous run) and reports create-to-ready p50 and max, host free memory and `host_firecracker_rss_mb` (host-wide: every Firecracker process on the host, not only the clones) before and after, and
`pass`, `fail` or `unsupported` for each of the checks below. It runs on the daemon host only (it refuses a `BRIQYARD_URL`
that is not this machine; a port forward to loopback passes that check, so run it on the host itself) and records the host: hostname and whether it is itself a guest (`nested`, from the `hypervisor` CPU
flag or `/sys/hypervisor/type`). What each check proves differs:
- **VMGenID** tests the hypervisor and the kernel: the guest has the device and logged `crng reseeded due to virtual machine fork`
  more often than before the seal (the park hook records that count), which the driver does only when the ID changed.
  `unsupported` when the kernel config has no `CONFIG_VMGENID`.
- **Host MAC** (`mac_host`) is an outside observation of the activation path, not a hypervisor check: the guest init sets the MAC
  and the host learns it from the guest's ARP reply. The run flushes the host's entry (`ip neigh flush to <ip>`), makes one request,
  then `ip neigh show <ip>` must show the assigned MAC (`06:b1:` and the address), distinct per clone. `unsupported` when the
  flush fails (it needs root or passwordless `sudo`) or the entry cannot be read.
- **MAC, clock and RNG** test the activation path only. `clone_configure_v1` writes the daemon's per-clone MAC, wall clock and
  entropy into the guest before the clone is ready, so they pass whenever that path works, whatever the hypervisor restores.
  They catch a regression of that path: the guest `eth0` MAC against the daemon's rule and across clones, the wall clock (the
  skew is a lower bound: the guest read its clock somewhere between the host's start and end of the exec, so the exec round trip is
  inside the window, and a guest clock without sub-second digits is truncated and counts as a second wide; the check passes when
  that lower bound is at most 1 s, so the true skew can be up to 2 s) although the template is `--age-seconds` old, and fresh kernel randomness across clones.

Whether a VMClock device is present is reported across all clones, not judged. The last line is always one JSON summary, also
after an error. `ok` is true and the exit status 0 only when every check is `pass`: a `fail`, an `unsupported` check or a clone error
makes it false and the status 1; `--allow-unsupported` excuses only `unsupported` checks (recorded in the summary). A usage error (`--clones` below 2 or
above 64, `--age-seconds` below 5, `--memory-mb` not positive) exits 2 without JSON. A `BRIQYARD_URL` that is not this machine
exits 1 with the JSON line and the error; it makes no call to the daemon, so there is no teardown. The run fails too if its machines or namespace are not all destroyed afterwards. On a nested
host the timings are relative only; the gate counts only a run on a native host with `ok` true and `allow_unsupported` false.
