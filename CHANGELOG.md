# Changelog

## 0.2.41 — 2027-01-02

### Upgrade notes

- **From 0.2.39 or older, the 0.2.40 upgrade notes below apply as well**, and from 0.2.37 or older the 0.2.38 ones.
- **The init's digest is the one of 0.2.37 to 0.2.40**, and this release changes neither the Firecracker build nor the guest kernel: by itself it does not ask for seeds to be made again.
- **A large machine's disk cache is also dropped before any reclaim** (#425, ADR 0218): once its index of cached pages passes twice `disk_cache_drop_mb` (64 MiB at the default). A machine of 6 GiB or more that reads at random over much more of its disks than that index covers loses most of the host's cache of those reads. No new setting.
- **A machine made before 0.2.34 wakes with the right clock** (#424, ADR 0217), as do its forks, restores and clones: when its init does not set the clock on a resume, the daemon runs a small program in the guest, as root from `/run`, once and for at most 1 s. A failure is a warning and the wake goes on. A machine already running late stays late until it next resumes or boots. The daemon alone does this: no reseal.
- **`placement.balance_cpu` is a new fleet setting, off by default** (#423, ADR 0216). Off, placement is unchanged. Daemons report their CPUs and `host ls` shows them. A fleet older than this release refuses the key: remove it before going back.
- **Going back loses the two fixes**: a large machine can again be killed at its VMM's ceiling by that index, and old machines wake late again from their next resume.

### Features

- rank new namespaces by memory and CPU (#423) ([b85fb2f3](https://github.com/briq-cloud/briqyard/commit/b85fb2f37baea6c93cccd68f1da0b9767b6a7eeb))


### Fixes

- drop a large index of cached disk pages before any reclaim (#425) ([acf13872](https://github.com/briq-cloud/briqyard/commit/acf13872d06f5cd601513e1086d81aee78ee7ed5))

- set the clock of a resumed guest whose init does not take the time (#424) ([436065e0](https://github.com/briq-cloud/briqyard/commit/436065e003a08cafa2ec85814e4cb0d454b75659))

## 0.2.40 — 2027-01-01

### Upgrade notes

- **From 0.2.37 or older, the 0.2.38 upgrade notes below apply as well**, seeds and templates included.
- **The init's digest is the one of 0.2.37, 0.2.38 and 0.2.39**, and this release changes neither the Firecracker build nor the guest kernel: by itself it does not ask for seeds to be made again.
- **`disk_cache_drop_mb` is a new daemon setting, on by default at 32** (#421, ADR 0215). An older daemon refuses a configuration that names it: remove the key before going back.
- **Going back loses the disk cache drop** (#421): a machine of 6 GiB or more under wide disk I/O can again be killed at its VMM's ceiling, as before this release.
- **A nested or ordinary guest's larger VMM ceiling is accepted on adoption and launched by none** (#418, #421, ADR 0213, ADR 0215). A later release that launches one must not be installed on a host that has not run this one.
- **A create is counted once only when the fleet and the host both run this release** (#419, #420, ADR 0214), in either order. Until then the previous rule holds.
- **New guest disks are made without ext4's `orphan_file`** (#416, ADR 0211). Existing disks and cached images are not converted.
- **Alert rules change** (#414, #415, #417): new disk health rules, and other thresholds and timings. They reach an installed monitoring only when `hack/install-monitoring.sh` runs again.
- **Going back after those rules are installed raises `Disk health no longer reported`** for each host that had reported it, for up to 7 days (ADR 0209): silence it.

### Features

- report the host's disk health and alert on it (#414) ([540bada9](https://github.com/briq-cloud/briqyard/commit/540bada903c542ac481ce559909193b63c748aff))

- a host's report names the creates it counts (#419) ([d3dee23b](https://github.com/briq-cloud/briqyard/commit/d3dee23b96d9013b63b1949fb4ee610dbbda314e))


### Fixes

- compress the registry backup harder and widen its byte warning (#415) ([5a57bc1e](https://github.com/briq-cloud/briqyard/commit/5a57bc1ee1f5748dc93de4b84de0715dd4c739a9))

- accept a nested guest's larger VMM ceiling on adoption (#418) ([720f5ac4](https://github.com/briq-cloud/briqyard/commit/720f5ac47cea8a40b176ff9cb73553e4ff1842d0))

- alert when someone should act (#417) ([8d9e8c19](https://github.com/briq-cloud/briqyard/commit/8d9e8c19ad89059cd885f9a57a6f5b7b647b7ff5))

- count a create once when a report lands while it is in flight (#420) ([f12d329c](https://github.com/briq-cloud/briqyard/commit/f12d329c5d54fffeff565084c02bb5f5a7432f8d))

- drop the host's cache of large machines' disks before it gets a VMM killed (#421) ([e339ed58](https://github.com/briq-cloud/briqyard/commit/e339ed58cff69d12238c208cca515c2fc6551270))


### Performance

- make guest disks without ext4's orphan_file (#416) ([2345238e](https://github.com/briq-cloud/briqyard/commit/2345238e6f8df757c1df52ca8e8b98ecb5dd68be))

## 0.2.39

- Version-only candidate artifact; no runtime code changed.

## 0.2.38 — 2026-12-27

### Upgrade notes

- **On x86_64, seeds, warm slots and templates made before the upgrade are refused and must be made again** (#406, ADR 0206). Stop naming the old seeds before the first host upgrades, and seal and name new ones after the last. Creates are cold in between. Keep the old seed machines until you have ruled out a rollback.
- **A suspended machine, or its own memory snapshot, still resumes** when the only change to its boot identity is the CPU template of the release before. It keeps that template, as do machines that run through the upgrade, and can still hang until it boots cold. After a rollback, a machine suspended with the new template boots cold, files kept. This includes an older machine that booted cold on this release.
- **A host with outstanding warm ownership, or an assigned cold start not yet launched, refuses the hand-over** (ADR 0123, ADR 0206). `briqyard warm-maintenance` reports eligibility. If the older daemon dies between the replacement of its binary and the hand-over while such a start is held, the new daemon refuses to start; putting the older release back does not make the host eligible to upgrade again.
- **The first hand-over from 0.2.37 still waits the full drain once** on a protected host that holds a pending ticket added since its daemon started (#407). Later hand-overs can carry it; a new ticket still pending at hand-over can force another full drain.
- **Moving a stopped machine on start is in this release with its writer off** (#395, ADR 0187). Do not enable it: it requires arming a minimum rollback version first, which turning the writer off does not clear.

### Features

- relocate eligible stopped machines on opted-in start (#395) ([90028a7c](https://github.com/briq-cloud/briqyard/commit/90028a7ce98783c1749d1b160fa314103ed244be))


### Fixes

- never write first-create records to the registry backup (#404) ([f6ffe7a8](https://github.com/briq-cloud/briqyard/commit/f6ffe7a8d5e1ecacde91bd8dd633f5ac712acb42))

- read an interrupted link listing again instead of failing a namespace removal (#407) ([e406d0ce](https://github.com/briq-cloud/briqyard/commit/e406d0ce9cb7c86d0c36f523f31341e421d544a7))

- hide paravirtual spinlock wake-ups from guests (#406) ([49ef73db](https://github.com/briq-cloud/briqyard/commit/49ef73db5736874c5a957e66a35bd10060a02728))

- do not count a full host's refusal of a create the caller sends again (#408) ([a1c5b17b](https://github.com/briq-cloud/briqyard/commit/a1c5b17b882600c49853902260939fc6552bb16d))

- read a seed's listing and status at once (#409) ([eb2b189f](https://github.com/briq-cloud/briqyard/commit/eb2b189f1aad2238e14265e1d3db1a700793fc52))

- send each write at once on the API and execution listeners (#410) ([379677a6](https://github.com/briq-cloud/briqyard/commit/379677a670c601bc403cdda70ccbfd436e939209))

- write the registry on one line (#411) ([ccea01c4](https://github.com/briq-cloud/briqyard/commit/ccea01c4df1a5247be8b62178a856e0421247259))


### Maintenance

- wait for a dropped probe port and lock to be released (#401) ([1e3bf83c](https://github.com/briq-cloud/briqyard/commit/1e3bf83cab5da9cefb2c258cd66d1689b45efc89))

- fix the fake udevadm race and the empty suite selection (#405) ([425c0a90](https://github.com/briq-cloud/briqyard/commit/425c0a90216fcd55c0a9bc5fef91b70ed454ca24))

## 0.2.37 — 2026-12-25

### Upgrade notes

- A protected host whose old daemon could not write a hand-over witness still takes its first full drain (60 seconds, or 80 with a retained renewable receipt), then rechecks the wall clock. Later orderly hand-overs can carry the remaining time without clearing inherited tickets. Old readers safely fall back to the full drain.
- Suspended wake tracing now breaks out VMM API polling, vsock connection, first pong and clock refinement (#394). The timing is off at the default log level.
- The guest init sources and dependencies are unchanged.

### Fixes

- keep large backup streams within multipart limits (#399) ([d49c4c76](https://github.com/briq-cloud/briqyard/commit/d49c4c763ff3be08ba93a41520d159e7c7621c96))

- preserve handover timing across inherited mutation tickets (#402) ([fdbc0803](https://github.com/briq-cloud/briqyard/commit/fdbc080330faa78955a723c2b3e58dcd2249e475))

## 0.2.36 — 2026-12-25

### Upgrade notes

- **The guest init is expected to be unchanged from v0.2.35.** The host binaries now use optimization level 3; the init still builds for size. Compare both architecture digests in `SHA256SUMS`. From v0.2.33, the init differs: follow the v0.2.34 seed and template reseal guidance below.
- **Image pulls use public endpoints or operator-configured registry origins** (#391). Inventory image references that point to private network registries before upgrading. Image pulls and concurrent DNS forwards are now bounded (#390, #387).
- **The append-only execution journal writer is off by default** (#376). Before enabling it, use the runtime's journal reader for inspections. This installer requires the compatible reader even for a rollback; v0.2.33 and v0.2.35 already have it.
- **Stopped-machine move support in this release is the reader and recovery side** (#370), not activation for new moves. Older runtimes cannot safely read stopped-move custody. The installer refuses fallback to them when custody or a durable reader requirement exists. Do not set `stopped_move_floor_epoch` on an older fleet.
- **The available-memory alert requires rerunning the monitoring installer** (#389). Upgrading the daemon alone does not install the alert.

### Features

- read and settle stopped-machine move custody (#370) ([ec45421d](https://github.com/briq-cloud/briqyard/commit/ec45421dd6e0bdab16f2cd95d7e90d663c8b448c))

- alert when a host's available memory is under 8 GiB (#389) ([b86785ac](https://github.com/briq-cloud/briqyard/commit/b86785ac14d9abb665cb2dc8875f48ff7f1023ad))

- certify a target memory refusal before start or fork (#392) ([7a8708f6](https://github.com/briq-cloud/briqyard/commit/7a8708f62410b3682fd92a402846f70e90b9bb7b))


### Fixes

- bound concurrent DNS forwards (#387) ([61655864](https://github.com/briq-cloud/briqyard/commit/616558647ac65f82ef745c260413e73dbecc3fce))

- bound image pulls by size and time (#390) ([fb210810](https://github.com/briq-cloud/briqyard/commit/fb21081024b7c96aae0180044c293d53e332607a))

- image pulls connect to public addresses only (#391) ([557c8143](https://github.com/briq-cloud/briqyard/commit/557c8143155d9aa3e1306c1f0cae9e7149b0c338))


### Maintenance

- wait for a spawned child's command line before identifying it (#388) ([0b38117d](https://github.com/briq-cloud/briqyard/commit/0b38117d5c6e4e55197d6ccff51618dcc7ea4161))


### Performance

- a host can switch the append-only journal log on (#376) ([e8a4a968](https://github.com/briq-cloud/briqyard/commit/e8a4a968a8b1e1e8365695e398333c86dde902c1))

- build the host binaries at opt-level 3 (#379) ([908c8400](https://github.com/briq-cloud/briqyard/commit/908c84005241f437b6a4b236423164e3e8c6761c))

- take a right device link without waiting for udev's queue (#384) ([a70691c9](https://github.com/briq-cloud/briqyard/commit/a70691c92cf642843e45cbac0cc62c9e9e2ae7a0))

- make a seed create's root clone and data volume side by side (#386) ([86cb833f](https://github.com/briq-cloud/briqyard/commit/86cb833f447eaa7299acb23bedf504256f1628fb))

- time a sandbox seed create step by step (#383) ([98c69476](https://github.com/briq-cloud/briqyard/commit/98c694765c28ec985f1bf15034f8f8ee1e470bb8))

## 0.2.35 — 2026-12-24

### Upgrade notes

- **The init does not change (ADR 0101).** Seeds and named templates sealed on v0.2.34 stay usable. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.34 `SHA256SUMS`.
- **Changed default (breaking): `conditions.memory_pct` is 100, was 95** (#382). To set it back, set `memory_pct: 95` under `conditions:` in the daemon's config, which is read at its start. Admission never commits past capacity, so at the default `memory_pressure` stays false, its alert does not fire for memory, and a host takes creates until its memory is spoken for. The fleet's `fill_ceiling` still applies to new namespaces. A create or fork into a namespace whose host is full is then refused by that host, without `dispatched: false`. A value under 100 keeps headroom for wakes and starts. Rolling back the release makes the default 95 again; a value you set stays as set. This release is numbered 0.2.35 by exception: a breaking change would ordinarily raise the minor version.
- **Endpoint connections (TCP, HTTP, WebSocket) are now closed when their machine stops, sleeps, is destroyed or moves to another address** (#385). A client that keeps a connection open should reconnect; a new connection wakes a sleeping machine. No configuration change.
- **A hand-over or a start can take up to 60 s longer** while VMMs that are exiting go away (#374, ADR 0189). Wait 150 s for `serving again`, not 90 s.
- **Upgrade the fleet for the create signals.** Its `capacity` refusal of a create that asked no host says `dispatched: false` (#375, ADR 0190), and a caller can send `x-briqyard-will-retry: true` so that a refusal it retries is not counted in `briqyard_fleet_unschedulable_total` (#377, ADR 0191). An older fleet sends no field and counts every try.
- **A sealed sandbox seed can be stopped** to free its reservation; its clones are not affected and nothing starts it again (#378, ADR 0192). A daemon's start no longer boots a sandbox seed, sealed or not: one running when the host reboots stays stopped. Rolling back to v0.2.34 with a stopped sealed seed has not been tested.
- **`resuspend_diff` is new, off by default and experimental** (#372, ADR 0188). Leave it off outside disposable hosts. Where it was set, remove it, restart this daemon and check that no record holds `resuspend_intent` before installing an older one.

### Documentation

- correct the e2e check totals (#373) ([3f47f043](https://github.com/briq-cloud/briqyard/commit/3f47f0430463f4fcee1331a7b472445a65d76f74))


### Features

- say when a create refused for capacity asked no host (#375) ([ef9296e1](https://github.com/briq-cloud/briqyard/commit/ef9296e1bd287fcd7140cc34c4bfabf92be06031))

- a sealed sandbox seed stops on request (#378) ([058c4196](https://github.com/briq-cloud/briqyard/commit/058c4196df73823951306e4a09a0787a66aba90b))

- **Breaking:** memory_pressure defaults to 100 % committed (#382) ([b38ccf6c](https://github.com/briq-cloud/briqyard/commit/b38ccf6cb2d044b9a3debeef1bbce414b68f8b8f))


### Fixes

- the startup barrier waits for a VMM that is still exiting (#374) ([3d7c61d4](https://github.com/briq-cloud/briqyard/commit/3d7c61d43c6fa65704876b66a72a28b45cdf6cae))

- do not count a capacity refusal the caller will retry (#377) ([13e23a2a](https://github.com/briq-cloud/briqyard/commit/13e23a2a9487a6162b1310c4a1d998db09cd49bc))

- move the warm config tests to the end of the file (#380) ([9a150001](https://github.com/briq-cloud/briqyard/commit/9a1500016db5d630f9db5f9f2d11d2fbcf26bc42))

- close endpoint connections when their machine goes (#385) ([299772c2](https://github.com/briq-cloud/briqyard/commit/299772c2c43652da2fecab0abb24873659a44baa))


### Performance

- suspend a restored guest from a reflink and tracked Diff (#372) ([7a2a0dca](https://github.com/briq-cloud/briqyard/commit/7a2a0dcab03ad7c39accda4bc75834ef10b09dab))


## 0.2.34 — 2026-12-23

### Upgrade notes

- **The init changes, so its digest does (ADR 0101).** A clone from a seed or named template sealed before is refused; a create that does not ask for one boots cold. Seal them again from a source that runs the new init: the seal checks the guest's own executable, so a machine that kept the old init will not do. The upgrade moves the host's configured init digests that match the outgoing init (ADR 0172). Compare each architecture's `briqyard-init` digest in the candidate and v0.2.33 `SHA256SUMS`.
- **A resumed guest gets the host's wall clock (#368, ADR 0185), only with the new init.** A machine keeps the init on its root disk, over cold boots too: one made before this release, its clones and its forks included, still wakes with the time it went to sleep until its root disk is made again (an image change, ADR 0024). That keeps the volume and loses what was written outside it. The daemon logs a warning at such a resume, and an ordinary wake's `resumed` event says `clock_set: false`.
- **Guests have pressure stall information (#369, ADR 0186).** `psi=1` is in every machine's boot arguments. An existing machine gets it at its next cold boot, not at a wake; a seed, warm slot or named template once it is sealed again from a source booted with it. `kernel_args: "psi=0"` turns it off on a host, and like any `kernel_args` also turns off the seed and named-template profiles there.
- **`placement.second_choice_hosts` (new fleet setting, empty by default; #366, ADR 0184).** Set it after the fleet is upgraded. It moves no existing namespace. Listing a host concentrates new work on the others: wakes there can be refused 503 `capacity` more often, and draining a host can need more room than is left ([FLEET-OPERATIONS](docs/FLEET-OPERATIONS.md)).
- **The memory panel fix (#367)** does not arrive with a daemon upgrade: run `hack/install-monitoring.sh` again from this release.
- **Rolling back to v0.2.33.** Roll the hosts back first, with the current bootstrap, then the fleet; remove `placement.second_choice_hosts` before the older fleet starts, as it refuses the field. Configured init digests that match move back. A root disk keeps the init it was made with. The older daemon sends no time at a resume, so wakes keep the snapshot's time again. Seeds and templates sealed on v0.2.34's init are refused; ones sealed on v0.2.33's and still kept need no new seal if otherwise compatible. A machine booted with PSI keeps it across resumes and loses it at its next cold boot unless the host's `kernel_args` sets `psi=1`.


### Features

- guests have pressure stall information (#369) ([b44c5d89](https://github.com/briq-cloud/briqyard/commit/b44c5d89bbadb753159f92087e3dd8025874ff53))

- hosts a new namespace takes after the others (ADR 0184) (#366) ([70b93b8e](https://github.com/briq-cloud/briqyard/commit/70b93b8e46eaff97cf6b156d80ad78e228caa785))


### Fixes

- set a guest's wall clock when it resumes from a memory snapshot (#368) ([7f35d394](https://github.com/briq-cloud/briqyard/commit/7f35d394f892828ec1cf512254ddff7fc3eb3228))

- compare machine memory with its configured limit (#367) ([617d1f7e](https://github.com/briq-cloud/briqyard/commit/617d1f7ee0fbbf2a538ff09a7db7e2a530e4f11b))

## 0.2.33 — 2026-12-22

### Upgrade notes

- **Firecracker 1.19.0, the checked series ported (#360, ADR 0183).** The checked bundle holds Firecracker and jailer v1.19.0 (upstream commit `2877ca69`) with the series that makes block snapshot preparation fallible, ported to the new threaded block device. A host installing this release runs 1.19.0 for every machine it starts afterwards.
  - Memory snapshots are tied to the Firecracker version and binary (ADR 0027) and 1.19 moves the snapshot data version to 13.0.0. An ordinary machine suspended under 1.17 stays suspended until it is started; its next start boots cold from its disks and emits `booting: its memory snapshot was taken under ...`, not `resumed`. A clone of a seed or named template sealed before is refused with a client error (there is no cold-clone fallback), and the old warm slots are ineligible for new claims and are drained; refilling needs a source sealed again with the new Firecracker. A machine that is running keeps its 1.17 process until its next start.
  - The daemon approves the 1.19.0 jailers by digest (ADR 0068): the upstream archive's and the checked bundle's, for x86_64 and aarch64. A configured jailer that is not approved fails startup recovery: the daemon reports `recovery_unresolved` and refuses new managed launches. Install this release's checked bundle with its daemon.
  - **`block_queues` (new host setting, off).** A number of queues for every writable drive, capped at the machine's vCPUs, each served by a worker thread of its own. Absent, as before. It applies at a machine's next cold boot; a snapshot keeps the count it was taken with. On a shared 4 vCPU runner, one or more queues cut the exec p95 under a guest disk flood 5 to 13 times and the slowest exec 8 to 46 times (ADR 0183, Measurements); no count is selected. A daemon before this release refuses the field.
  - After a compatible rollback to v0.2.32, ordinary machines suspended under 1.19 boot cold on their next start; a snapshot that still matches the restored 1.17 boot identity can resume. The older daemon refuses a configuration with `block_queues`: remove it before rolling back.
- **The init is expected to be unchanged by this release.** No file of the init or of its dependencies changed, nor the toolchain pin (1.97.0). Compare each architecture's `briqyard-init` digest in the candidate and v0.2.32 `SHA256SUMS` (ADR 0101).

### Documentation

- the measurements of Firecracker 1.19 and block_queues (#363) ([af0dd79c](https://github.com/briq-cloud/briqyard/commit/af0dd79c98a117a4152e06c1d572a900a8e45095))


### Features

- Firecracker 1.19.0, the checked series ported to the threaded block device, block_queues (#360) ([e26b6626](https://github.com/briq-cloud/briqyard/commit/e26b66266eb3c1e763555eba2e8385656faa5ab7))


### Maintenance

- run the plain x64 jobs on CI Router (first slice) (#358) ([d993b374](https://github.com/briq-cloud/briqyard/commit/d993b3748f02ad7539b11f25c029890a3c338f35))

- qualify a Firecracker candidate on a disposable KVM runner (flood, suspend/wake) (#359) ([b5ec3536](https://github.com/briq-cloud/briqyard/commit/b5ec3536f6011f1c82e1d15a09b8abb03648e1de))

- flood harness reads the JSON of a fio ended by a signal, runs a window of tens of seconds, keeps the raw fio output (#361) ([79c41c67](https://github.com/briq-cloud/briqyard/commit/79c41c6728bbddf3c80a2f66d71e4633e41c255e))

- flood harness lays out fio's files before the timed run (#362) ([e8adb6ce](https://github.com/briq-cloud/briqyard/commit/e8adb6cea755cf86e60b24e7adb07fd7ff243aba))

## 0.2.32 — 2026-12-19

### Upgrade notes

- **Ordered gateway puts (#354, ADR 0180).** Daemons and the fleet serve `PUT /v1/namespaces/{id}/gateway/at/{generation}` and report `gateway_generation_v1` in their status; `GatewayView` gains `generation`. No client sends it yet, so rolling a host or the fleet changes nothing until a caller does. The fleet writes to a host by this route only after reading the flag from that host, in any rolling order.
  - A gateway's machine record gains `gateway_generation`, written only once an ordered put was made. v0.2.31 ignores the field and keeps it when it rewrites the record, so a rollback needs no fold. But a v0.2.31 plain put changes the spec without moving the generation, so after a rollback the number no longer says which credentials run: a caller compares the credentials it reads, not the number.
  - An ordered put is to a namespace that exists (404 otherwise); the first put of a namespace is the plain one.
- **TAPs are made for the machine's jail uid (#356, ADR 0182).** The daemon's TAPs had no owner, which kernels with the fix of CVE-2026-99281 (`tun: Require CAP_NET_ADMIN to attach to an ownerless device`) refuse to a jailed Firecracker (it runs as the machine's own uid, without capabilities): on such a host a jailed machine did not start. A jailed machine's TAP is now created `user <uid> group <gid>` of its jail, at each boot, so a TAP an older daemon made is replaced at the machine's next start. An unjailed machine's TAP is as before. No config field, no capability, nothing granted to the jail.
  - An ordinary running machine keeps the TAP it attached to across the hand-over. An assigned run's recovery and adoption already replace its TAP before adopting the live VM (default-off unbound path); that is not changed here.
  - A rollback to v0.2.31 makes ownerless TAPs again, which is fine on a host that has not taken the kernel fix. v0.2.31 cannot start a jailed machine on such a kernel: roll a patched-kernel host forward, not back, and do not take the kernel fix on a host that must stay on v0.2.31.
  - The `native-upgrade` test installs the previous release first and creates jailed machines on it, so on a runner image with the kernel fix (ubuntu-26.04, 7.0.0-1024-azure) it cannot pass until a release with this fix is the previous one. It passes on ubuntu-24.04 (v0.2.31 to 26311a4, API down 4.07 s), and this release's own gate runs there for that reason (#357); the override is to be removed once this release is the previous one.
- **Refused seed creates (#353, ADR 0181).** Fleet only, no daemon change, no config field, no capability. A sandbox route gains a `refused` flag in the registry. An older fleet reads such a route as unresolved and fences as before, never less. A host's capacity or validation refusal of a seed create, followed by its own lookup missing the request, now settles the route instead of fencing the namespace and the host for good.
  - Routes already stuck before this release are not repaired: they lost the answer that settles them. They stay fenced until an explicit operator reconciliation (ADR 0076).
- **The init is unchanged by this release.** An x86_64 musl build of v0.2.31 and of this candidate gives the same digest, `82592dc1…26d3`. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.31 `SHA256SUMS`: they are expected to match, so seeds are not sealed again (ADR 0101).
- The entries for #348, #349 and #352 are described by their own PRs and ADRs 0178 and 0179.

### Features

- a confirmed Invalidate retires its installation's ownership and discovery intents (ADR 0178) (#349) ([b77e86ed](https://github.com/briq-cloud/briqyard/commit/b77e86ed2d61bf81a4aef0a4cf4d3ff5224c8b40))

- kernel_fault host condition from the kernel's taint flags (ADR 0179) (#352) ([01c75691](https://github.com/briq-cloud/briqyard/commit/01c756916f052270412a2ca291fe7ba59e3ab602))

- refuse a gateway put at a generation behind the gateway's (SYL-824) (#354) ([26311a46](https://github.com/briq-cloud/briqyard/commit/26311a46590c8d0af712a51710a237906b76510c))


### Fixes

- make a machine's TAP for the uid its Firecracker runs as (ADR 0182) (#356) ([976c0e04](https://github.com/briq-cloud/briqyard/commit/976c0e0408ef41f6b89e22a227b6b9c633118ff5))

- unlock a journal's writer lock when it is dropped (#348) ([b19821ad](https://github.com/briq-cloud/briqyard/commit/b19821adcb70df2667b365ab1753a4c17588f441))

- a host's refusal settles its forwarded seed create route (SYL-847) (#353) ([546df9af](https://github.com/briq-cloud/briqyard/commit/546df9af629e53f1eecb128e6a05ab08afd937f6))

### Maintenance

- run the release upgrade gate on ubuntu-24.04 for v0.2.32 (#357) ([dd989c3e](https://github.com/briq-cloud/briqyard/commit/dd989c3e5b437f879eca1261cf7dce52415cc5ee))

## 0.2.31 — 2026-12-17

### Upgrade notes

- **New config fields, both off by default:** `network.policy_forks` (daemon) and `placement.policy_forks` (fleet), ADR 0176. With them unset or false, nothing changes: a fork of a machine bound to a gateway policy is still refused. An older binary refuses either field, so take it out before rolling such a host back.
- **Rollback stays possible until a policy fork exists.** Machine records gain `policy_fork`, written only for a policy-bound fork, so `journal.json` and every machine record without one keep v0.2.30's on-disk format, apart from `gateway_verified_at` below. A rollback to v0.2.30 needs no fold while no such record exists.
  - Once a host holds one, in any state, a hand-over to a daemon that does not answer `policy-fork-v1` is refused.
  - With such a record present, the way back is to set `network.policy_forks: false` and roll forward. Removing the field is not enough.
- **Fleet:** `PUT /v1/namespaces/{ns}/gateway?source_machine=` places a policy fork's gateway on its source's host, or refuses it without spilling to another host. A quota PUT with `source_machine` is refused.
- **Start grace for a new policy gateway (#346, ADR 0177).** An idle stop of a policy gateway is refused for 30 s after the daemon first verifies the run's loaded policy, during the PUT that starts it. Before this, a sweeper tick after the PUT and before the caller's readback could stop the gateway, and the readback answered `409 gateway_policy_unverified`.
  - A policy gateway's record gains `gateway_verified_at`, written only once it is verified. v0.2.30 ignores the field and drops it on its next write, so a rollback needs no fold.
  - A gateway adopted at hand-over keeps what is left of its grace. A record from v0.2.30 or earlier gets one 30 s grace at its first readback after the upgrade.
  - No config field. `gateway_needed` is unchanged: a gateway still stops once its grace has passed and no consumer needs it.
- **The DNS fix (#271)** answers `.internal` only to sources in the gateway's own /24.
- **The init is unchanged by this release.** An x86_64 musl build of v0.2.30 and of the candidate before #346, which changes only `briqyardd`, gives the same digest, `82592dc1…26d3`. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.30 `SHA256SUMS`. They are expected to match, so seeds are not sealed again (ADR 0101).

### Features

- policy-bound disk forks (ADR 0176) (#344) ([25c86fca](https://github.com/briq-cloud/briqyard/commit/25c86fca16480dac1bde5fdae5a06477f3cbbe44))


### Fixes

- reject queries from other namespaces (#271) ([e04738b7](https://github.com/briq-cloud/briqyard/commit/e04738b7ceb10067a94926dcc2d0ab24cfb2c1ab))

- keep a new policy gateway running for a start grace (#346) ([2b8b8120](https://github.com/briq-cloud/briqyard/commit/2b8b8120ab097f543ec37cdec183eed33724b1e9))


### Maintenance

- wait for the gateway's sleep before c7.rm_stopped (#347) ([4a88ca52](https://github.com/briq-cloud/briqyard/commit/4a88ca52055b24c71d6eec261ff8004e668458ef))

## 0.2.30 — 2026-12-15

### Upgrade notes

- Daemon only: the change is in `briqyardd`'s gateway resolver and machine networking (#342). The fleet is unchanged. No config field is added, and `journal.json` stays byte-identical to v0.2.29, so there is no migration and a rollback to v0.2.29 needs no fold. Every daemon and fleet version that supports v0.2.29 works with this release.
- The gateway resolver admits a non-`.internal` lookup upstream only for a source registered open (ADR 0015). Registered Inside (`via`/`none`) sources get NXDOMAIN. Unregistered sources are dropped, including queries queued during the start window.
  - At daemon start or hand-over, open machines register once the tables are applied. Until then their outside lookups are dropped and retried, while `.internal` names still answer.
  - A fresh attach or clone activation registers the machine before its link goes live, and undoes that registration if the host refuses it.
  - The cutoff applies to new admissions. A lookup admitted before a policy tightens may still finish or retry its upstream send.
- The init is unchanged by this release: nothing #342 changed is compiled into it. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.29 `SHA256SUMS`. They are expected to match, and seeds are not sealed again (ADR 0101).

### Fixes

- forward only for sources registered open, after their rules apply (#342) ([33779997](https://github.com/briq-cloud/briqyard/commit/337799973416abd4134449be5dae8080de8e1577))

## 0.2.29 — 2026-12-14

### Upgrade notes

- Version-only release: the code is identical to v0.2.28 (no commit since its tag besides this version change).
- No config field is added and `journal.json` stays byte-identical to v0.2.28: no migration, and a rollback to v0.2.28 needs no fold. Every daemon and fleet version that supports v0.2.28 works with this release. The `execution-journal-capabilities` probe still answers `execution-journal-log-v1` only: this release reads append-only journal logs and writes none, like v0.2.28.
- The init is unchanged by this release (ADR 0101): its crates keep their own version. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.28 `SHA256SUMS`; they are expected to match, and seeds are not sealed again.

## 0.2.28 — 2026-12-11

### Upgrade notes

- No config field is added, and `journal.json` stays byte-identical to v0.2.27: no migration, and a rollback to v0.2.27 needs no fold. Every daemon and fleet version that supports v0.2.27 works with this release.
- The lean journal commit is the default (ADR 0174, #338): one copy and one serialisation per ordinary commit (installation and compaction commits differ), with the same durability sequence. `BRIQYARD_JOURNAL_COMMIT=legacy` restores the previous path in the authority and the daemon; unset or `lean` is the default, and any other value takes the default with a warning. Each service reads it once at startup and logs the mode it holds (`execution authority journal commit`, `execution host journal commit`). The switch and the legacy path go once a release carrying the lean path has served production hosts.
- This release reads append-only execution journal logs (ADR 0175, release N, #339) and writes none: the log writer is tested but unreachable in production, and journals stay v1. `briqyardd` and `briqyard-fleet` answer the new `execution-journal-capabilities` probe with `execution-journal-log-v1`; nothing requires it yet, and `scoped-execution-capabilities` is unchanged. New operator verbs: `briqyard-fleet journal read <dir>` (never takes `writer.lock`), `journal repair-tail <dir>` and `journal fold <dir>` (both take the lock; fold writes a stopped v2 journal as v1).
- The init is unchanged by this release: nothing #338 or #339 changed is compiled into it (the changed `briqyard-api` files sit behind its `execution-admission` feature, which the init does not enable). Compare each architecture's `briqyard-init` digest in the candidate and v0.2.27 `SHA256SUMS`; they are expected to match, and seeds are not sealed again (ADR 0101).

### Features

- read append-only journal logs (ADR 0175, release N) (#339) ([1557bf99](https://github.com/briq-cloud/briqyard/commit/1557bf9995ab87c08d82f07c53f74e4b709d3bf2))

### Performance

- one copy and one serialisation per journal commit (ADR 0174) (#338) ([c00416fc](https://github.com/briq-cloud/briqyard/commit/c00416fc817317865229065925e55c27f5728f78))

## 0.2.27 — 2026-12-10

### Upgrade notes

- Fleet only, no daemon change (ADR 0173, #336): every supported daemon version works, and hosts need no upgrade for this release. The fleet advertises the capability `namespace_vacate_v1`.
- New optional `placement` settings, so upgrade the fleet before setting them (the placement section rejects unknown fields, so an older fleet refuses them): `placement.probe_ms` (default 1000 ms, 0 turns the probe off, otherwise 100 to 60000), `placement.vacate_window_sec` (default 600 s, 10 to 3600) and `placement.vacate_connect_ms` (default 3000 ms, 100 to 10000). Do not leave them set when booting an older fleet.
- A fresh namespace created on a host the fleet can prove unreachable can now be vacated and placed again. The fleet also probes `/v1/status` on every host that is not `down` every `placement.probe_ms`; probes are counted in `briqyard_fleet_host_probes_total{result="answered|failed"}`.
- The init is unchanged by this release: no crate it depends on changed since v0.2.26. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.26 `SHA256SUMS`; they are expected to match, and seeds are not sealed again (ADR 0101).

### Features

- vacate a fresh namespace from an unreachable host (ADR 0173) (#336) ([ef17d020](https://github.com/briq-cloud/briqyard/commit/ef17d020aa7edc9182787bda32a478b929ca22c1))

## 0.2.26 — 2026-12-10

### Upgrade notes

- `host upgrade` now moves the init digests of a host's configuration to the init it installs (ADR 0172): the values of `templates.init_ready_init_sha256` and `templates.sandbox_recipes[*].init_sha256` that equal the digest of the init the host runs now become the installed init's, in the candidate configuration, before `runtime_config`. A host keeps offering `init-ready-v1`, `service-ready-v1` and `sandbox-ready-v1` across a release whose init differs, and nobody edits the configuration of a registered host. Values that are not the running init's digest are left as they are. The upgrade is refused before anything is activated when the running init cannot be read while digests exist, or when `templates` holds an anchor, an alias, a merge key or a duplicate key, or a digest that has to change is not written as a plain or quoted 64-hex scalar.
- A rollback through the current bootstrap moves the digests back to the older init. Seeds sealed on the previous init are refused at launch (HTTP 400) until they are sealed again; the migration does not clear them (ADR 0101).
- A fleet-side prediction of a host's configuration digest after an upgrade must apply `runtime_init_digests` before `runtime_config`, with the digest of the target release's init.
- The init is unchanged by this release: compare each architecture's `briqyard-init` digest in the candidate and v0.2.25 `SHA256SUMS`; they are expected to match.

### Features

- host upgrade moves the configuration's init digests to the installed init (ADR 0172) (#331) ([a107f263](https://github.com/briq-cloud/briqyard/commit/a107f2633095fa74f23958483a993db213651457))

## 0.2.25 — 2026-12-10

### Upgrade notes

- Upgrade the fleet before setting `placement.suspect_read_ms` (optional, default 1000, 1 to 5000 ms): the placement section rejects unknown fields, so an older fleet refuses it. Do not leave it set when booting an older fleet.
- A host that fails a liveness read or a forward through its own fault is now ranked below every other host for new namespaces. This is a preference, never a refusal: when every host is suspect, placement is unchanged. Any answer or heartbeat clears it. Watch `briqyard_fleet_host_suspect_transitions_total` (`to`, `cause`); each transition also logs `host suspect state`.
- Read forwards now stop after 30 s without response headers. Creates and execs keep their 900 s bound. A lost host is found through the connection (5 s connect timeout, `TCP_USER_TIMEOUT` of 10 s on the control client, Linux only), which answers 502 `host_unreachable`.
- The host's execution journal now drops evidence of execs, grants and protections that expired more than an hour ago, so a busy host no longer fills it until every exec fails. No format change and nothing to configure. `execution journal full` is now logged as an error. Registration, highwaters, tombstones and fences are never dropped (ADR 0168).
- The execution authority logs one `execution_authority_timing` line per operation that waits for the issuer lock. Durations and an outcome class only; behaviour is unchanged.
- `briqyard-api` changed, which the guest init uses. The x86_64 init digest was identical to v0.2.24 in a local build. Compare each architecture's `briqyard-init` digest in the candidate and v0.2.24 `SHA256SUMS`; reseal seeds only for an architecture whose digest differs (ADR 0101).

### Features

- time the execution authority's issuer lock per operation (#326) ([3914e9eb](https://github.com/briq-cloud/briqyard/commit/3914e9eb3213d2410a8d607848a9baaa28e3d922))

- suspect host preference and fast-failing forwards (ADR 0169) (#329) ([fa407144](https://github.com/briq-cloud/briqyard/commit/fa407144a6eb18740285ee5038c5ed388d25d4cb))


### Fixes

- kill the gateway right after a direct probe so an allowed probe falls inside the closed window (#327) ([ccb30384](https://github.com/briq-cloud/briqyard/commit/ccb30384667bdf8617335edb7474744686d5cc73))

- retire host journal evidence by expiry (ADR 0168) (#328) ([442572b6](https://github.com/briq-cloud/briqyard/commit/442572b6ac8ae77648bf0f2705b90d1fd81166e2))

## 0.2.24 — 2026-12-09

### Upgrade notes

- This release has the same code as 0.2.23; only the version changed. It exists to exercise an in-place upgrade between two releases of identical code. Follow the 0.2.23 upgrade notes when upgrading from an earlier release.
- Compare each architecture's `briqyard-init` digest in the candidate and v0.2.23 `SHA256SUMS`; it is expected to match, and seeds need resealing only for an architecture whose init digest differs (ADR 0101).

### Maintenance

- release v0.2.23's code as v0.2.24 without code changes

## 0.2.23 — 2026-12-05

### Upgrade notes

- Upgrade the fleet before configuring `retirement_floor` or `initially_withdrawn_hosts`; older fleets reject these fields. Keep existing retirement pairs when changing the configuration. Do not remove `retirement_floor` to boot an older binary. Do not downgrade to a fleet that cannot enforce withdrawal, or remove `initially_withdrawn_hosts` to make a downgrade boot: an older fleet could place ordinary workloads on a withdrawn host.
- Permanent retirement uses `POST /v1/hosts/{id}/retirement`. Prefer `POST /v1/hosts/{id}/retirement/expected` to match the recorded TLS fingerprint and enrollment identity before retiring a host. After an uncertain response, use guarded `GET` on the same path; do not resend the POST or fall back to the unguarded route. `GET /v1/hosts/{id}/retirement/floor` separately confirms the exact retirement pair in the loaded floor.
- With `initially_withdrawn_hosts` enabled, use `POST /v1/hosts/initially-withdrawn` to enroll a host without opening it to ordinary placement. Read back the enrollment with `GET /v1/hosts/{id}/enrollment`. The exact-host create route `POST /v1/hosts/{id}/machines` checks for an active enrollment, not a caller-supplied enrollment ID. Use `POST /v1/hosts/{id}/readmit` to restore ordinary placement when enrollment is complete.
- The guest init uses `briqyard-api`, which changed in this release. Compare each architecture’s `briqyard-init` digest in the candidate and v0.2.22 `SHA256SUMS`; reseal seeds for any architecture whose init digest differs.

### Features

- add durable permanent host retirement (#315) ([6c351065](https://github.com/briq-cloud/briqyard/commit/6c351065ed654cdc98d07b449a9e9f3724a57861))

- verify a retirement against the loaded floor (#316) ([f8dcd0c8](https://github.com/briq-cloud/briqyard/commit/f8dcd0c882ba8b515dcec6c22fc8dfdd112ba5ba))

- add hosts with placement initially withdrawn (#317) ([1ed3645c](https://github.com/briq-cloud/briqyard/commit/1ed3645c44cb81cc0d73e67feb950c7584b85866))

- guard permanent retirement with expected predecessor identity (#319) ([aac08482](https://github.com/briq-cloud/briqyard/commit/aac084821ac598db80eb85fe14f9d1e5a963f15b))


### Maintenance

- qualify published v0.2.22 at full receipt capacity (#314) ([d15e816b](https://github.com/briq-cloud/briqyard/commit/d15e816b88096c9da90fd1cc4edbca7889d60c6a))

- permanently retire an emptied real-guest host in the two-host KVM fixture (#318) ([20b81423](https://github.com/briq-cloud/briqyard/commit/20b814236365d0050ea2e1423190c826cf0b96e2))

- qualify guarded retirement after real guest enrollment (#320) ([38274c83](https://github.com/briq-cloud/briqyard/commit/38274c837edbebb1f7ff20139252139b582d600b))

## 0.2.22 — 2026-12-03

### Upgrade notes

- **Egress signals are observations, not enforcement** (#307, #309). The daemon measures NAT'd IPv4 internet egress. Flows already open when an older daemon hands over a running machine are not counted. Read the raised-signal snapshot and follow events from its committed cursor, separately for each host. A host with unresolved recovery returns 503 on both reads and omits per-machine measurements; this does not mean zero traffic. The default thresholds are active on recovered hosts, with 10-second windows and two consecutive readings above threshold to raise a warning. Calibrate them against normal workloads before acting on alerts. Destination sampling defaults to off.
- **Conditional quota writes use a separate route** (#308). Use `PUT /v1/namespaces/{id}/quota/at/{version}` when a write must match the version read. An older server does not serve this route; never retry on the unconditional route. The plain quota PUT now rejects `If-Match` with 400. Quota reads and writes can return 503 `quota_unsynced` while the revision is not durable.
- **Point the CLI at the final API URL.** It no longer follows HTTP redirects for any command. For event reads through the fleet, rely on `host` and `reason` only after the serving fleet and the target daemon support them: a 0.2.21 fleet can return a fleet-wide page for a host-only read, and a 0.2.21 daemon ignores the reason filter. A 200 response alone does not prove either filter was applied.
- **Idle-protection receipts can be retired** (#310). A receipt that still protects a machine or has a pending owner is retained. Only after retirement can a fresh authenticated, journaled grant reuse the ID; the expired request stays invalid. The committed-receipt limit remains 4,096. An older compatible daemon can read surviving receipts but will not retire new history (ADR 0162).
- **Downgrade and guest init.** Remove any explicit `egress_signals` section before starting a 0.2.21 daemon; it does not recognize that configuration. The guest init's own source and toolchain did not change, but its shared dependency `briqyard-api` did. The init digest is expected, not verified, to match 0.2.21: compare both architectures' `briqyard-init` entries in the candidate's `SHA256SUMS` before reusing sealed seeds (ADR 0101).

### Documentation

- record the qualification failure disclosure boundary (#313) ([fc155c8b](https://github.com/briq-cloud/briqyard/commit/fc155c8b6dabe57f74a4142b24029694cd442434))


### Features

- conditional tenant quota writes and event filters by reason and host (ADR 0161) (#308) ([89073b7c](https://github.com/briq-cloud/briqyard/commit/89073b7c44f392e59b85c0cbd4ea5264fb0bfd4b))

- egress flow signals per machine (ADR 0161) (#307) ([8864d003](https://github.com/briq-cloud/briqyard/commit/8864d003738f8179a30c8a797d7e94e6f7bada65))


### Fixes

- withhold measurements after unresolved startup (#309) ([9dfea66e](https://github.com/briq-cloud/briqyard/commit/9dfea66ee3aba05b473cf122bc3246a5b9b38927))

- retire drained idle-protection receipts (#310) ([6d6a0596](https://github.com/briq-cloud/briqyard/commit/6d6a059614ee6529701892c4c308732eb1674ef7))


### Maintenance

- report a fixed failure ID for native qualification (#312) ([766213c2](https://github.com/briq-cloud/briqyard/commit/766213c258f6512b8b33f366b9354f1322b4c01d))

## 0.2.21 — 2026-12-02

### Upgrade notes

- **VMM page cache is throttled before the hard ceiling** (#299, ADR 0160). Every limited VMM leaf now gets `memory.high` 64 MiB below its `memory.max`, at launch and on adoption. A guest writing its disk is throttled and reclaimed before its VMM reaches `memory.max`. ADR 0160 calls this a mitigation, not a guarantee, for guests above about 4.9 GiB.
  - The bootstrap's cgroup delegation check now requires `memory.high`.
  - At launch, a failure to write `memory.high` refuses the start.
  - At adoption, the same failure turns `memory_protection` degraded, and the fleet then places nothing on the host.
  - A manual `memory.max` change must update `memory.high` as well (`docs/MEMORY-POLICY.md`). Otherwise the band keeps its old value until the next adoption.
  - Evidence: ADR 0160 records the band's effect with a hand-written band (three 10-guest buffered-write bursts: 9 of 30 guests killed without it, 0 with it) and lists the daemon's own launch and adoption as pending. The daemon-level check of this build on one staging host (launch and adoption read-back, bursts at three sizes, one filled 8 GiB guest, 0 VMM OOMs) is recorded on PR #299, not in the repository. The rollout qualifies the rest.
- **The daemon suspends every machine when it stops** (#303). A new `host_stopped` event reason names any machine it did not suspend or stop, with that machine's reason. The reason is an additive string value.
- **A hand-over can wait only for the deadlines of the commands it carries** (#304, ADR 0156). This applies when the outgoing daemon wrote its fence witness and the new one accepts it, which is the `host upgrade` and operator hand-over path. SIGTERM, a crash, a reboot, a hand-over that takes longer than 60 s, or any digest, boot or age mismatch keeps the existing drain (`docs/OPERATIONS.md`). The native hand-over is qualified by the rollout.
- **The start no longer waits for template verification, and each start phase is timed** (#295, ADR 0157). The verification pass runs in the background. Right after a start, reading a template the background pass hasn't reached hashes it inline. An interrupted pass answers a retryable 409. The start-time saving is not measured.
- **New region memory alerts** (#300, ADR 0158): a warning above 35 % and a critical above 60 % of a region's committed memory, each held for 10 minutes. Reprovision `hack/monitoring/grafana/alerting.yaml` to load them.
- **Init digest.** It is expected to be unchanged (ADR 0101). The init links only `briqyard-api`'s files, guest, session and version modules, and the modules that changed (event types, execution clock) are daemon-only. Before publishing, confirm both `briqyard-init-linux-<arch>` lines of the candidate's `SHA256SUMS` against 0.2.20's. If they match, sealed seeds stay valid across this upgrade. If they differ, reseal every host's seeds after its upgrade.
- **Unchanged:** the root size, the pool guard and the fleet's `placement` defaults (`placement.volume_lineages` still ships off). There's no change to an existing wire format.
- **Rollback to 0.2.20 is safe.** It ignores the hand-over fence witness file, `host_stopped` is additive, and a leftover `memory.high` is harmless.
- Roll the fleet and every host in the usual order.

### Features

- a hand-over waits only for the carried command deadlines (reland #297, ADR 0156) (#304) ([5536eb10](https://github.com/briq-cloud/briqyard/commit/5536eb10c6301739cc470700f3128046d1446b78))

- warn at 35 % and page at 60 % of a region's committed memory (ADR 0158) (#300) ([39ef9501](https://github.com/briq-cloud/briqyard/commit/39ef9501bafa44bcaad8818fa742251cacf185b1))


### Fixes

- suspend every machine on stop and name the ones left running (reland #294) (#303) ([9f134658](https://github.com/briq-cloud/briqyard/commit/9f13465886361a830cef4395ffb7579e846dfca3))

- throttle VMM page cache before the hard ceiling (#299) ([ad73fbc6](https://github.com/briq-cloud/briqyard/commit/ad73fbc65aa2632820fc703cd1d83b3b8ea97180))


### Performance

- time each start phase and verify templates after the listeners open (#295) ([2e99e850](https://github.com/briq-cloud/briqyard/commit/2e99e85088506a8ccc5a3e151795858d41fd5e0f))

## 0.2.20 — 2026-12-02

### Upgrade notes

- **Every host's sealed seeds and named memory templates are invalidated by this upgrade.** `host upgrade` now lifts `root_disk_gb` from absent or `8` to `20` in the candidate configuration (#287, ADR 0155), and the root size is part of every image key. Seal each host's seeds again after its upgrade, and probe them before it takes seeded creates. Machines keep the root they were made with.
- The same migration adds `conditions.disk_free_pct: 20` where it is absent, so `disk_pressure` starts at 80 % of the pool used (was 90 % by the daemon default). Check each host's pool before the roll: a host already over 80 % used comes up under `disk_pressure`, so the fleet places no new namespace there, and the condition blocks a runtime roll. An existing `disk_free_pct` or any `root_disk_gb` other than `8` is kept. A `conditions` mapping the installer cannot edit safely (flow, empty, anchored, aliased, merge key, duplicate key) refuses the upgrade before anything is activated.
- The bootstrap holds the kernel and microcode packages (`apt-mark hold`, recorded in `/etc/briqyard/kernel-holds`) on every run, after waiting up to ten minutes for a running unattended-upgrades transaction (#292, ADR 0154). A host gets the hold at this `host upgrade`. A kernel already installed and not yet booted is not held back: the bootstrap warns, and booting it is a planned drain, reboot, `KERNEL_ONLY=hold` and reseal. `KERNEL_ONLY=list|hold|upgrade` is the operator entry point for a planned kernel or microcode move.
- Volume lineages (#290, ADR 0153): a data volume can start from a lineage (`volume.from`) and be published into it on destroy (`DELETE /v1/machines/{id}?publish=`), with `GET`/`DELETE /v1/lineages` and the `briqyard lineage` CLI. A host advertises `volume_lineage_v1`. The fleet's `placement.volume_lineages` ships **off**, so stored admissions never name a lineage a rolled-back host cannot read. Callers that send neither `from` nor `publish` see no change, and an older daemon ignores the new `VolumeSpec` fields.
- The pool alert's summary now names the host's `conditions.disk_free_pct`. Reprovision `hack/monitoring/grafana/alerting.yaml` to pick up the wording.
- The init digest is unchanged since 0.2.19. `briqyard-init` depends on `briqyard-api`, which gained the lineage types, but the x86_64 musl init built at v0.2.19 and at this release with the same toolchain and commit string is byte-identical. Before publishing, confirm both `briqyard-init-linux-<arch>` lines of the candidate's `SHA256SUMS` against 0.2.19's. Seeds are still sealed again for the root size (first note).
- No change to an existing wire format. Roll the fleet and every host in the usual order.

### Documentation

- volume lineages, a data disk later machines start from (#288) ([a4cfbfc2](https://github.com/briq-cloud/briqyard/commit/a4cfbfc2fc7901ff4f68fb4ff14c0365305f3dc0))


### Features

- volume lineages (ADR 0153) (#290) ([36d4c66c](https://github.com/briq-cloud/briqyard/commit/36d4c66cb340c119b236e5014f5f69d80e050845))

- a new host gets a 20 GB root and a pool guard at 80 % (#287) ([ccb4ae4f](https://github.com/briq-cloud/briqyard/commit/ccb4ae4fdfba2e33ee1a6023ba9300267f926d39))


### Fixes

- hold the host kernel in the bootstrap (ADR 0154) (#292) ([5e2a2b73](https://github.com/briq-cloud/briqyard/commit/5e2a2b7395819bc412f89f5e141f757ebf6b7cd8))

- timing scripts no longer use date with a sub-second width (#293) ([d1163b36](https://github.com/briq-cloud/briqyard/commit/d1163b361a5353c0a667b5bb8b1ea78f730dec2d))


### Maintenance

- compare the rolled-back configuration with the retained one after the disk defaults (#298) ([d0c1bab9](https://github.com/briq-cloud/briqyard/commit/d0c1bab9cd53bfb10c931162a3da338c827b04c3))

## 0.2.19 — 2026-11-30

### Upgrade notes

- Exec on a machine whose guest floods its disk waits out a slow vsock handshake instead of failing: `guestc::dial` waits up to 15 s (was 5 s) for the `OK` on its one connection, and the machine dispatch routes (exec, session, ping, and the `/files/...` stream and its capability ping) are bounded at 20 s per step (was 10 s); the exec stream route pings for the capability first and then dispatches, each step bounded at 20 s, so it can take up to about 40 s (was about 20 s). A silent handshake reports its own error (#284, ADR 0152; validation on real hosts is pending). Resets before the `OK` are still retried, and nothing is written before it, so a request is never sent twice.
- Scoped and guarded execution keep their 10 s bounds; their handshake is now cut at 10 s instead of 5 s. Control exchanges (freeze, thaw, sync, destination control) stay at 10 s. The probe kill path bounds its guest shutdown at 5 s, so it does not hold the machine lock longer.
- Pings with no outer bound (assigned-run settle, adoption, bind, template sealing and template start) now wait up to 15 s per handshake attempt for a silent handshake instead of 5 s. A reset is retried, up to four attempts in all, each with its own wait, so a stalled guest's worst case for those steps goes from about 20 s to about 60 s.
- API clients that bound a synchronous exec at command timeout + 15 s must allow more than 20 s beyond the command timeout; briq's provider margin is raised with this release (ADR 0152).
- Daemon-only change: the fleet, the CLI, the bootstrap and `briqyard-api` are unchanged since 0.2.18. Guest-init code, its dependencies' code and the toolchain are unchanged; confirm the candidate init checksum against 0.2.18 before reusing existing seeds.
- No wire format change. Roll the fleet and every host in the usual order.

### Fixes

- wait out a slow vsock handshake under guest disk load (#284) ([0a276dac](https://github.com/briq-cloud/briqyard/commit/0a276dac811dcd0985e349a8bd4f51e0c648dc4e))

## 0.2.18 — 2026-11-30

### Upgrade notes

- Machines no longer get a `cpu.max` ceiling. The jailer sets only `cpu.weight` (millis / 10, at least 1): a machine can use idle CPU above its reservation, and a busy host still shares CPU by reservation (#281, ADR 0150). Placement, admission and quotas still count `cpu_millis`, now documented as a reservation. A running machine keeps its old `cpu.max` until its next start. No API or wire field changes, only descriptions.
- Install and activate run a new `cpu_performance` step in `host_provision`. It turns boost on (`cpufreq/boost=1` on AMD, `intel_pstate/no_turbo=0` on Intel), sets every cpufreq policy to the `performance` governor, writes `/etc/tmpfiles.d/briqyard-cpu.conf` so every boot applies both again, and prints what it applied. The policy is host-wide and applies at install, before activation, so machines still on the old runtime run under it too. A setting the kernel refuses prints a warning and the install goes on: amd-pstate refuses boost for the whole boot when the firmware started with `HWCR.CpbDis` set; such a host needs Core Performance Boost enabled in firmware and a drained reboot (OPERATIONS.md). Record each host's output when it activates.
- The fleet writes the churn of creates and deletes (namespaces, pins, machines, endpoints, versions and floor, replay routes, admissions, each host's namespace list) to the registry backup at most every ten minutes. Host identity, tokens, TLS pins, pool keys and state, retired keys, join tokens and namespace moves are still written at once; telemetry alone still waits an hour (#282, ADR 0151). Expect about 144 versions a day instead of about 1,430. This slows version growth but does not stop it: if the bucket's non-current expiry rule is not expiring (ADR 0151), prune old versions with the owner key and check the lifecycle rule.
- A restore from the newest object can miss up to ten minutes of create/delete state. `briqyard-fleet restore` now raises `namespace_version_floor` a million past every version it reads, and the runbook says to let every host report before admitting creates.
- New metrics `briqyard_fleet_registry_backup_latest_puts_total` and `briqyard_fleet_registry_backup_latest_put_bytes_total`, and two warnings: "Registry backup writing too fast" and "Registry backup failing". The warnings fire only once `hack/monitoring/grafana/alerting.yaml` is provisioned to Grafana.
- The CLI's machine view says `CPU reserved` where it said `CPU limit`.
- Guest-init code, its dependencies' code and the toolchain are unchanged since 0.2.17 (comment-only edits in briqyard-api). Confirm the candidate init checksum against 0.2.17 before reusing existing seeds.
- No wire format change. Roll the fleet and every host in the usual order.

### Fixes

- write the churn of creates and deletes to the registry backup every ten minutes (#282) ([f01bbd1a](https://github.com/briq-cloud/briqyard/commit/f01bbd1ae65cb66f4e835602ce30f6b5909451c9))


### Performance

- CPU burst without cpu.max; hosts boost at the performance governor (#281) ([c8542156](https://github.com/briq-cloud/briqyard/commit/c8542156e828dd1f906cfe9ed0d95e1681fdcf4f))

## 0.2.17 — 2026-11-27

### Upgrade notes

- The authority now retires operation, delegation, protection and allocation evidence 1 h after its last expiry. Registration, ownership, invalidation, revocation and discovery intents, and the `ownership:*` and `delegation:*` highwater entries, retire once the host's registration generation has moved past them; `registration:*` highwater stays (#278, ADR 0149). The journal stays format v1, and the 0.2.11, 0.2.14 and 0.2.16 readers open a retired journal (tested against their sources).
- Nothing is swept at open. A journal that is already full recovers at the host's first registration at the next generation after the upgrade, with no hand edits.
- New signals with target `execution_journal`: WARN `execution journal near capacity after retirement` at 75 % or more after an authority action, and ERROR `execution journal full` when an installation is refused. Residue within one registration generation is reclaimed only by the control plane's registration rollover (OPERATIONS.md).
- The sealed v3.1 primitives (#275) add only refusal-only `briqyardd sealed-guard` and `sealed-custodian` commands; ordinary behavior is unchanged and nothing activates sealed execution.
- Guest-init source and toolchain are unchanged. Confirm the candidate init checksum against 0.2.16 before reusing existing seeds.
- No wire format change. Roll the fleet and every host in the usual order.

### Features

- add sealed v3.1 native primitives (#275) ([72ad4d93](https://github.com/briq-cloud/briqyard/commit/72ad4d93a2f3a00b133a0c0c54e627839e58d876))


### Fixes

- retire authority journal evidence by expiry and registration generation (#278) ([804ee402](https://github.com/briq-cloud/briqyard/commit/804ee4024063b37720b3f8e1c6e3e1726e0ff60c))


### Maintenance

- sample the gate every 20 ms across the daemon kill (#279) ([7fb82413](https://github.com/briq-cloud/briqyard/commit/7fb82413d669286ae597e6aad5150c8dad39cef3))

## 0.2.16 — 2026-11-23

### Upgrade notes

- The authority now compacts fully acknowledged, expired raw credentials on qualified writes, which keeps journal headroom (#274). The on-disk journal stays format v1, and its read-only projection is `authority journal-project`. 0.2.14 and 0.2.15 binaries still read a compacted journal, but they don't maintain headroom.
- Cold-born loaded-policy admission for hostname allowlists (#272) is available only where the deployment opts into gateway policy; otherwise behavior is unchanged.
- Guest-init source, dependencies and toolchain are unchanged. Confirm the candidate init checksum against 0.2.15 before reusing existing seeds.
- No wire format change. Roll the fleet and every host in the usual order.

### Features

- cold-born loaded-policy admission for hostname allowlists (#272) ([caec5d3e](https://github.com/briq-cloud/briqyard/commit/caec5d3e852a8b163c173b827b88091ffcec76e8))

- compact expired authority credentials (#274) ([e7e39ab9](https://github.com/briq-cloud/briqyard/commit/e7e39ab9ca7fd37954867c36a1e8de8df26ed27b))


### Fixes

- qualify candidate seals before restoring source authority (#269) ([ee3a1900](https://github.com/briq-cloud/briqyard/commit/ee3a19007078c0ffb3d2b913068e40acf3fbc4c4))


### Maintenance

- qualify requests during fleet-first native upgrades (#262) ([13ec930b](https://github.com/briq-cloud/briqyard/commit/13ec930b5fa5be8c1799aed8ecaf0cba75fa0a7f))

- cover single-host mixed-version traffic and admission (#263) ([2d481037](https://github.com/briq-cloud/briqyard/commit/2d4810372d9a7e7e8c69df491d3ac3115e393439))

- qualify two-host fleet-first mixed routing (#264) ([64d69178](https://github.com/briq-cloud/briqyard/commit/64d69178f36509738047ef991139b5934e6e6682))

- qualify nested guests in exact-artifact mixed upgrades (#265) ([ee39f0ac](https://github.com/briq-cloud/briqyard/commit/ee39f0acce22669c1dad4e927cec561bf16c6f8e))

- qualify independent mixed-version admission charges (#266) ([19993b90](https://github.com/briq-cloud/briqyard/commit/19993b909b5cb332bc51f7f26be6e6dbaa7d4b56))

- qualify physical admission in mixed-version upgrades (#268) ([3baf0398](https://github.com/briq-cloud/briqyard/commit/3baf03986c39720cc05e403ddf0e957f4b9974c4))

- qualify mixed-version standalone authority (#267) ([6c47105d](https://github.com/briq-cloud/briqyard/commit/6c47105d46a8276a2b80c3fe72434f2f636fbb97))

- verify mixed admission dispatch resources (#270) ([713eadd7](https://github.com/briq-cloud/briqyard/commit/713eadd7525fe31d1876c39c6b224ee00a72382c))

- select a subset of suites on dispatch (#273) ([91cafe8f](https://github.com/briq-cloud/briqyard/commit/91cafe8fa0498fbffd124f950e0ef84e134812de))

## 0.2.15 — 2026-11-16

### Upgrade notes

- Runtime behavior is unchanged from 0.2.14; this maintenance release adds native qualification of pinned cold creates and execution while a host drains.
- Guest-init source, dependencies and toolchain are unchanged. Confirm the candidate init checksum against 0.2.14 before reusing existing seeds.

### Maintenance

- qualify pinned creates while a host drains (#260) ([453b0ba9](https://github.com/briq-cloud/briqyard/commit/453b0ba96c95ac4b3e8cc4a68b617a855bca75f8))

## 0.2.14 — 2026-11-16

### Upgrade notes

- Guest-init source, dependencies and toolchain are unchanged. Confirm the candidate init checksum against 0.2.13 before reusing existing seeds.
- No wire or storage format change. Roll the fleet and every host in the usual order: the clock fix (#256) takes effect on each host as it upgrades, the installer-read change (#257) once the fleet runs 0.2.14. While a mutating installer action is in flight, `installation_status` now answers the state before it (`unknown` for a record being created) instead of waiting (ADR 0141).

### Fixes

- keep the clock lower bound monotonic within a second (#256) ([9b2271c8](https://github.com/briq-cloud/briqyard/commit/9b2271c8bae72d3bdc8e18ce3df7cb9f74e9d834))


### Performance

- serve installer reads without the issuer lock (#257) ([29469dd8](https://github.com/briq-cloud/briqyard/commit/29469dd80fdbdf9aa220fbb70a5db2bff5fa9b9d))

## 0.2.13 — 2026-11-16

### Upgrade notes

- Runtime behavior is unchanged from 0.2.12; this maintenance release adds native named-clone contract qualification.
- Guest-init source, dependencies and toolchain are unchanged. Confirm the candidate init checksum against 0.2.12 before reusing existing seeds.

### Maintenance

- qualify native named clone resource contracts (#254) ([1e5b7319](https://github.com/briq-cloud/briqyard/commit/1e5b7319f4c32bbd64654f72d6e87ca9f4de1330))

## 0.2.12 — 2026-11-15

### Upgrade notes

- Upgrade the fleet and operator CLI before using `prepared_upgrade_v1`, `require_ready`, or `stay_draining`. Omitted flags preserve the previous upgrade behavior.
- The embedded installer prepares verified artifacts before admission withdrawal. Package provisioning and activation still follow withdrawal; existing long-lived transports can still be cut during handover. Custom bootstrap scripts retain their previous behavior.
- The guest-init implementation and toolchain are unchanged. Confirm the candidate init checksum against 0.2.11 before reusing existing seeds.

### Features

- prepare host artifacts before admission withdrawal (#248) ([4f73f4fb](https://github.com/briq-cloud/briqyard/commit/4f73f4fb14330d1a45e6aa432ad68b0c963aed8e))
- hold admission for external verification (#249) ([0e8f64ed](https://github.com/briq-cloud/briqyard/commit/0e8f64ede36da1a1081832166d148eb9521d7391))
- record durable upgrade phase timings (#250) ([ec5787d1](https://github.com/briq-cloud/briqyard/commit/ec5787d1b81a9b72df0baff64c1f05d3ec968c8a))
- report loaded configuration and process identity (#251) ([004281a4](https://github.com/briq-cloud/briqyard/commit/004281a42785d7654ee686d8e8a0d5c047f785c1))

### Fixes

- inherit named clone resources and preserve source profiles (#252) ([cc6baa99](https://github.com/briq-cloud/briqyard/commit/cc6baa997d62c6b5fa53960fd560f5cf6c4cc86a))

### Maintenance

- split standalone installer sources and tests (#247) ([8f2a7ff6](https://github.com/briq-cloud/briqyard/commit/8f2a7ff6fed7f65031419c7662d181dc6d344a92))

## 0.2.11 — 2026-11-15

### Upgrade notes

- Upgrade the fleet before adding `conditions.probes` to any daemon (ADR 0133): an older fleet reads a probe's true condition as pressure and refuses creates for the namespaces on that host. Without probes nothing changes.
- A protected namespace's network removal now answers 409 `namespace_protected` with `Retry-After` instead of 500; clients that retried on 500 should retry on this 409.
- The fleet's registry backup is now zstd-compressed JSON inside the age envelope (ADR 0032). This release reads both formats; an older fleet cannot read a backup this release wrote, so to restore one with an older fleet, decrypt and decompress it by hand (`age -d … | zstd -dcf`, docs/FLEET-OPERATIONS.md). No configuration changes.
- The guest init does not change, so its digest stays the same as 0.2.10 (ADR 0101): existing seeds stay valid.

### Features

- avoid hosts whose probed service is down when placing a new namespace (#244) ([47b56de3](https://github.com/briq-cloud/briqyard/commit/47b56de354b00c641c42286a67fff5f488a116b8))

### Fixes

- answer a protected namespace with 409 namespace_protected (#243) ([6fee9ce0](https://github.com/briq-cloud/briqyard/commit/6fee9ce01bf67fccae69e914256216781d6fda94))
- compress the registry backup before sealing it (#246) ([1eea628d](https://github.com/briq-cloud/briqyard/commit/1eea628daabf7145d1a9152568d075cfc3d48733))

## 0.2.10 — 2026-11-14

### Upgrade notes

- The standalone execution authority takes SHA-256 digests of the host and fleet administrator bearers (`host_administrator_sha256`, `fleet_administrator_sha256`) instead of the plaintext, because it only compares them with its scoped credentials. Plaintext files and fields are still accepted in this release, hashed on read and dropped; the next release removes them. Move authority configs to digests and delete the plaintext files the authority can read. The daemon's own bundle is unchanged.
- The guest init does not change, so its digest stays the same as 0.2.9 (ADR 0101): existing seeds stay valid.

### Features

- authority accepts administrator digests instead of plaintext (#241) ([700763c3](https://github.com/briq-cloud/briqyard/commit/700763c32c0aae31aef7e6b67dd9a9afcc7fed04))

## 0.2.9 — 2026-11-14

### Upgrade notes

- Among hosts otherwise equal, a new namespace and a sandbox admitted across hosts go to the host with the lowest share of its memory in use, not the one with the most free memory (ADR 0132). Every earlier key (readiness, pressure, capabilities, region, reservation, disk and CPU, the nested preference, a validated seed, fewer boot waves) comes first, as before. Hosts of different sizes now fill at the same rate. Namespaces already pinned stay where they are. No configuration changes.
- The guest init does not change, so its digest stays the same as 0.2.8 (ADR 0101): existing seeds stay valid.

### Features

- place a new namespace or sandbox on the host with the lowest share of memory used (#239) ([4579bca0](https://github.com/briq-cloud/briqyard/commit/4579bca06c3e6367153f40a6d88bfb386ff78214))

## 0.2.8 — 2026-11-12

### Upgrade notes

- `/tmp` is a directory of the root disk, not a tmpfs (ADR 0131). The init makes it a directory with mode 1777 and empties it at each boot; a resume from a snapshot with memory keeps it. A build that wrote gigabytes there no longer takes the machine's memory, and what it writes now counts against the root disk's free space.
- The guest init's code changed, so its digest changes from 0.2.7 (ADR 0101). Existing seeds and running guests keep the init they were sealed with. Compare the candidate's `SHA256SUMS` line for `briqyard-init-linux-<arch>` and reseal seeds as `docs/OPERATIONS.md` (Upgrade) says: set each recipe's `init_sha256` to the new digest before the host upgrades, or the host reports no named-memory profile after it.

### Fixes

- put /tmp on the root disk, not in a tmpfs (#237) ([ea78a65e](https://github.com/briq-cloud/briqyard/commit/ea78a65e1ac9b441eba341ba3eb59b36b92a2943))


### Maintenance

- seeded sandboxes in a spilling placement admission (#236) ([1f019981](https://github.com/briq-cloud/briqyard/commit/1f019981115306cdeea836ff4953a2654283635f))

## 0.2.7 — 2026-11-11

### Upgrade notes

- The heartbeat carries each host's boot admission (`boots_at_once`, `boot_queue`) and a placement can answer the new `busy` outcome with a queue `depth` (ADR 0130). Roll the fleet before the hosts so it reads the new heartbeat; an older fleet ignores the fields.
- The fleet advertises `placement_spill_v1: true` in `GET /v1/status`. A placement admission with `spill_when_busy: true` passes over a region whose boot queue is at least `placement.spill_waves` deep. An older fleet refuses the unknown field with 422, so a control plane must check the capability first and resend without the flag when a flagged admission is refused.
- New fleet settings: `placement.spill_waves` (default 2; 0 turns spilling off) and `placement.busy_read_ms` (default 300, 1 to 1000), how long a placement waits for a fresh read of a busy region's hosts. An older fleet refuses a config that sets either: remove them before rolling back.
- Rolling the fleet back below 0.2.7 cannot load a placement record whose outcome is `busy`, whether pending, dispatched or a tombstone. Roll back only once none is stored: stop sending `spill_when_busy` (or set `placement.spill_waves` to 0) and wait until they are pruned: a record whose requirements are all dispatched goes one window (24 hours) after its last change, one with any requirement still pending expires a window after its last change and its tombstone goes a window later (48 hours); a record whose create route is still kept goes with that route.
- The guest init is unchanged from 0.2.6, so its digest is too (ADR 0101): seeds need no resealing.

### Documentation

- spill a burst to the next allowed region when boots queue (#232) ([b35ffb5a](https://github.com/briq-cloud/briqyard/commit/b35ffb5a4ca2ec22538ae3cceeb94ba4bae25c45))


### Features

- boot queue in the heartbeat (ADR 0130 phase 1) (#233) ([6bb4ced8](https://github.com/briq-cloud/briqyard/commit/6bb4ced8eb9db54a9fd0d9282fdd651904b3ebd0))

- spill a burst to a later region when the first is busy (#234) ([94c99f0a](https://github.com/briq-cloud/briqyard/commit/94c99f0ae8663fef3ef3c41fa4544c9125bd0bcd))

## 0.2.6 — 2026-11-11

### Upgrade notes

- v0.2.5 was never published, so 0.2.6 is the first release with placement admission: the fleet advertises `placement_admission_v1: true` in `GET /v1/status` and answers the new placement admission route (ADR 0128). An older fleet answers 404 to it, which is never capacity, so a control plane that offers a region preference must require 0.2.6 first. Rolling the fleet back below 0.2.6 reads placement records as seed admissions; roll back only when no placement admission is pending and the tombstones have been pruned. See "Rollback" under "Placement admission across regions" in `docs/FLEET-OPERATIONS.md`.
- Also first published here: `boots_at_once` defaults to one and a half times the hardware threads, at least 2 (ADR 0129); an explicit value still wins.
- The guest init's code changed from 0.2.4 (service-ready loaded templates, #219, and the follow-ups in #222), so its digest changes (ADR 0101). Existing seeds and running guests keep the init they were sealed with. Seeds sealed against an older init need resealing: compare the candidate's `SHA256SUMS` line for `briqyard-init-linux-<arch>` first. `templates.service_ready` stays off by default and needs the exact init digest.
- With `templates.service_ready` on, #222 closes the exec admission race at park: park waits (at most 5 s) for already admitted executions to spawn, the hook's process group is killed and reaped before the checks, and a refusal whose thaw is not confirmed within 10 s answers `park_unrecoverable` and stops the source (ADR 0127). No change while the flag is off.

### Fixes

- fleet: the placement admission hold defaults to 4 minutes (was 10)
- service-template follow-ups from #220 (#222) ([d3cf502a](https://github.com/briq-cloud/briqyard/commit/d3cf502af1d3bba26264b63977a63c8433278b0d))

## 0.2.5 — 2026-11-11

### Upgrade notes

- The fleet advertises `placement_admission_v1: true` in `GET /v1/status` and answers the new placement admission route (ADR 0128). An older fleet answers 404 to it, which is never capacity, so a control plane that offers a region preference must require 0.2.5 first. It asks once before any host is asked to create anything.
- Rolling the fleet back below 0.2.5 reads placement records as seed admissions: a `cold` record fences nothing, a pending `sandbox-seed` record fences its namespace and host and is never forgotten, and an `expired` tombstone cannot be loaded. Roll back only when no placement admission is pending and the tombstones have been pruned (two windows, 48 hours). See "Rollback" under "Placement admission across regions" in `docs/FLEET-OPERATIONS.md`.
- The guest init's code changes (service-ready loaded templates, #219), so its digest changes from 0.2.4 (ADR 0101). Existing seeds and running guests keep the init they were sealed with. Compare the candidate's `SHA256SUMS` line for `briqyard-init-linux-<arch>` and reseal seeds before turning on `templates.service_ready`, which stays off by default and needs the exact init digest.
- `boots_at_once` now defaults to one and a half times the hardware threads, at least 2 (ADR 0129); an explicit value still wins.

### Documentation

- placement admission across an ordered list of regions (#221) ([0da5e716](https://github.com/briq-cloud/briqyard/commit/0da5e71618c1977fba5414fe02fab8c5e8be9fef))


### Features

- service-ready loaded templates behind a default-off flag (#219) ([0e5e9b12](https://github.com/briq-cloud/briqyard/commit/0e5e9b12cc3c43b13b88da48d940ae83fe7225d6))

- placement admission across an ordered list of regions (ADR 0128) (#224) ([74865581](https://github.com/briq-cloud/briqyard/commit/7486558163303a97403f6a281e9d81a598093968))


### Performance

- boot 1.5 × the hardware threads at once by default (#223) ([f4380409](https://github.com/briq-cloud/briqyard/commit/f4380409b5f59482f466e562d178b2afa74f12b5))

## 0.2.4 — 2026-11-10

### Upgrade notes

- Stopped updates accept an optional `probes` object that atomically replaces the stopped machine's probes with its image and environment; an empty object clears them, and omission preserves them. Older hosts refuse the field as unknown, so callers must require 0.2.4 before sending it.
- `FileRequest` v1 commitments are defined but dormant: no routes, grants, admission or guest-protocol changes are active.

### Features

- define scoped file request commitments (#215) ([90ae6bce](https://github.com/briq-cloud/briqyard/commit/90ae6bcef67ce22d0a59be0cfd5bcde3c4dc7916))

- atomically replace probes in stopped updates (#216) ([e703de67](https://github.com/briq-cloud/briqyard/commit/e703de6763684cd4b7b8df9c6b9d13282fbf80e8))

### Fixes

- verify streamed upload acknowledgements against the host-computed byte count and SHA-256 (#214) ([1f7db636](https://github.com/briq-cloud/briqyard/commit/1f7db63674364a996f6da767a5f7d146b5536905))

## 0.2.3 — 2026-11-10

### Upgrade notes

- Scoped listeners remain disabled without explicit authenticated provisioning. Their durable journals bind ownership, delegation versions, immutable projections and one-shot admissions; uncertain operations recover through status without dispatch replay.
- Opening scoped host state establishes permanent `scoped-execution-v1` / schema 5 compatibility authority. Renewable operations require `scoped-execution-v2` / schema 6. Older binaries must not open retained scoped state; managed handover and rollback enforce these requirements.
- The guest init changes to support renewable execution. Compare the candidate's exact `SHA256SUMS` and reseal seeds with the new init before using that capability. Existing running guests retain their original init and execution capabilities.

### Features

- add durable scoped command channel (#206) ([e503c6bf](https://github.com/briq-cloud/briqyard/commit/e503c6bf0f14f5ad3b2240c160d7d85bcc02a94a))

- bind immutable projections and renewal versions (#208) ([9f4a2470](https://github.com/briq-cloud/briqyard/commit/9f4a24704706e5fc150a9aac7e3d2e5fa0131b78))

- expose authenticated live installation identity (#209) ([2faf6f2b](https://github.com/briq-cloud/briqyard/commit/2faf6f2bf2a0c80fb86fb617013f5f30932a1ae3))

- provision isolated authenticated runtime listeners (#210) ([4023b3ff](https://github.com/briq-cloud/briqyard/commit/4023b3fffe5e4188a8640fea0ba03bb91c82dc33))

- add dormant renewable operation continuation (#211) ([42e965a5](https://github.com/briq-cloud/briqyard/commit/42e965a5fabf7d0078ad2206cdd2dce10d06ea93))

### Fixes

- Apply clock uncertainty once per scoped command deadline check. Retain the signed wall expiry separately from the initial monotonic cap, preventing premature quiet-command termination without extending authorization.

## 0.2.2 — 2026-11-09

### Upgrade notes

- Image-created machines use stopped-update receipts; assigned machines keep their existing lifecycle. The init digest is expected to remain unchanged (ADR 0101): no init source or dependency changed. Confirm the exact candidate's init digests in `SHA256SUMS` before reusing sealed seeds.

### Features

- `POST /v1/machines/{id}/stopped-update` records the complete cold image and environment target after compare-and-swap and VMM exit. Exact-nonce `GET` recovers the receipt without replaying the POST ([757de264](https://github.com/briq-cloud/briqyard/commit/757de2648b0c3ee66f38fbcc45d552691b90d8f3)).

### Fixes

- Preserve accepted targets and nonce reservations after directory-sync failure; establish durability before later writes or lifecycle effects ([80ae1b55](https://github.com/briq-cloud/briqyard/commit/80ae1b5509dedc07cb7389f9f5747deab8f2abd3)).

### Maintenance

- Verify native unbound claim and refill (#202) ([f3c21764](https://github.com/briq-cloud/briqyard/commit/f3c21764846d8985911a2756263dcf27f3fb4878)).
## 0.2.1 — 2026-11-09

### Upgrade notes

- Initial assigned machines accept live volume growth and stopped complete boot-file replacements (ADR 0125). Schema 3 update journals require `assigned-update-v3` and permanent protocol floor 4; rollback must support retained authority.
- The init's digest is expected not to change (ADR 0101): no init source or dependency changed. Confirm the exact candidate's init digests in `SHA256SUMS` before reusing sealed seeds.

### Fixes

- Ordinary stopped image, environment and volume changes require positive VMM exit before any part of the update moves. Missing or unsettled launch proof, a nonzero pid or an unexited live handle refuses the update; effective no-ops remain no-ops. Snapshot-affecting changes boot fresh at the next start (ADR 0024).

### Tests

- Extend artifact-backed upgrade qualification with retained-set rollback refusal and candidate restoration, plus aged template siblings checked for guest clock, network identity and separate vsock execution. Native qualification remains pending execution.

## 0.2.0 — 2026-11-09

### Upgrade notes

- Stopped assigned machines accept image and complete environment updates, including before the first continuation (ADR 0080). An empty environment clears it; omission retains the pending environment. The next start consumes the update and boots cold. Schema 2 creation-update authority requires this release; a rollback must support any durable update authority still present.
- Initial running assignments accept DATA-volume growth before their first continuation; stopped assignments accept complete boot-file replacement (`[]` clears it, omission preserves pending files). These updates use schema 3, the `assigned-update-v3` capability and permanent protocol floor 4. Managed installation, handover and automatic rollback reject weaker binaries; schema 1/2 journals retain their existing bytes and validation (ADR 0125). Clearing boot files does not delete paths previously written in the guest.
- **Breaking:** SIGUSR2 now checks the same conservative warm-catalog predicate as `briqyard warm-maintenance`, under exclusive warm then namespace admission retained through exit. Compatible replacement capabilities alone no longer permit handover with outstanding warm ownership, including healthy assigned workloads. Settle ownership through its normal lifecycle; the check never drains workloads. The daemon being replaced must implement this guard, so it cannot protect the first upgrade from an older daemon.
- Pools with nonzero desired capacity, outstanding claims, warm machines, holds, transitions, pending assignments and unsettled run authority refuse maintenance. Valid historical claim receipts whose destinations are absent from both live and durable machines, and settled run histories with matching durable machine/reference and reader links, remain valid history. Malformed, inaccessible, inconsistent or over-budget state refuses without repair or cleanup. An eligible observation is not a handover permit.
- Native handover, workload continuity, warm auto-claim/refill and recovery qualification remain open. Init digest continuity and any need to reseal seeds remain pending `hack/init-digest-check.sh` and comparison of the exact candidate's init digests in `SHA256SUMS` (ADR 0101).

### Features

- Define version-one scoped execution grant, allocation and permit types with optional Ed25519 verification. No daemon or fleet route accepts these credentials; administrator authentication is unchanged (#196, ADR 0120) ([0847399e](https://github.com/briq-cloud/briqyard/commit/0847399ed4cc4a3520ee9993e44c66dd43ad3b30)).
- Add durable scoped-execution issuer and host admission, with atomic quota debits, consumed admission receipts, frozen run identity and bounded guest access (#199, ADR 0124). Scoped HTTP access remains unavailable; administrator routes keep their existing authentication and behavior ([c37d21dd](https://github.com/briq-cloud/briqyard/commit/c37d21dd49be572f90b354fea0bd00a0e4614566)).
- Retain the validated configuration input identity. `briqyardd --config PATH check-config` uses the same parser and validation and returns only that identity, or `configuration_invalid`, without opening host state. Defaults have a distinct identity; constructed configurations are unobserved (ADR 0121).
- Observe an exact sealed snapshot through authenticated `GET /v1/machines/{id}/snapshots/{snap}/sandbox-recipe`, including on loopback. The source lifecycle lock and existing provenance checks validate its recipe and runtime/configuration identity; observation creates no reservation or authorization (ADR 0122).
- **Breaking:** Add authenticated `GET /v1/maintenance/warm-catalog`, the `briqyard warm-maintenance` command and the shared SIGUSR2 handover guard (#197, ADR 0123) ([4f713342](https://github.com/briq-cloud/briqyard/commit/4f7133427ebd4f8325c67342f0a9bb1ffb6ec4a0)).

### Fixes

- A record deleted during a store listing is not an error (#195) ([c07f068a](https://github.com/briq-cloud/briqyard/commit/c07f068ab16f41246e1ee1da47219db152dad2b1)).
- Support stopped assigned image and complete environment updates, including an initial assignment before its first continuation (#198, ADR 0080) ([c1942295](https://github.com/briq-cloud/briqyard/commit/c194229582f6e982022c790adce31dc0de9e8626)).
- Preserve original process authority during initial assigned volume growth and stopped boot-file updates (#204, ADR 0125) ([3d75053b](https://github.com/briq-cloud/briqyard/commit/3d75053be23669169a0e3357f2ff757cf014ec0d)).

## 0.1.33 — 2026-11-08

### Upgrade notes

- The init's digest is expected not to change with this release (ADR 0101): no init source or dependency it uses changed. Confirm it in the candidate's `SHA256SUMS`: seeds sealed under v0.1.28 stay valid.
- The fleet forgets settled records (ADR 0119): accepted sandbox routes and settled admissions 24 hours after they settle, namespace versions once their namespace is pinned nowhere and nothing unsettled names it, pin times once their namespace is pinned nowhere. It prunes at start and on every heartbeat. Unaccepted routes and pending seed admissions are never pruned. A registry written by an earlier fleet has no times on these records: at the first start, the records of namespaces pinned nowhere go at once and the rest a day later, so the registry shrinks in two steps after the upgrade.
- A save that finds nothing changed since the last write no longer encodes the registry, and callers that waited behind a write share the next one.

### Performance

- bound the registry and skip saves that find nothing new (#193) ([27717f51](https://github.com/briq-cloud/briqyard/commit/27717f51ed521c23ecd0f8f8df9294a6196ce7e5))

## 0.1.32 — 2026-11-08

### Upgrade notes

- The init's digest is expected not to change with this release (ADR 0101): no init source or dependency it uses changed. Confirm it in the candidate's `SHA256SUMS`: seeds sealed under v0.1.28 stay valid.
- Namespaces are made in parallel (ADR 0118): only the choice and reservation of a subnet index stay under `namespace_create`; the bridge, the DNS listener and the record are done outside it, once per namespace. No action is needed. A namespace rename still holds the lock while it waits for its machine to stop.
- The fleet logs one `warn` line with the code and message of every 5xx it answers itself, and the host of every 5xx it relays.

### Fixes

- log the cause of every 5xx the fleet answers (#189) ([4763719b](https://github.com/briq-cloud/briqyard/commit/4763719bf6b82dd95e642a0541b796666fadc38e))


### Performance

- make namespaces in parallel (#190) ([6c20d10b](https://github.com/briq-cloud/briqyard/commit/6c20d10bb1e653c4bcd21f5a7192199ab40ab25c))

## 0.1.31 — 2026-11-07

### Upgrade notes

- The init's digest is expected not to change with this release (ADR 0101): no init source or dependency it uses changed. Confirm it in the candidate's `SHA256SUMS`: seeds sealed under v0.1.28 stay valid.
- Creates from a seed now overlap in their record step (ADR 0117): the warm and sandbox locks are shared unless a ready warm slot may serve the create. No action is needed. Under a continuous burst of seed creates, the warm refill tick skips and `fail_fast` claims answer pool-empty until there is a gap.

### Documentation

- cover a hung daemon and name the monitoring units (#186) ([acfe42ff](https://github.com/briq-cloud/briqyard/commit/acfe42ff6723aefd7208add7aed9d4ee2dce75c9))


### Performance

- seed creates record concurrently (#187) ([9a4ca9af](https://github.com/briq-cloud/briqyard/commit/9a4ca9afdd5cedb3cb81f61328a8b25f4a042e9c))

## 0.1.30 — 2026-11-06

### Upgrade notes

- The init's digest is expected not to change with this release (ADR 0101): no init source or dependency it uses changed, and `briqyard-api` gained only console-log types the init does not use. Confirm it in the candidate's `SHA256SUMS` line for `briqyard-init-linux-<arch>` against v0.1.29's (`365e5d1b…` on x86_64); if it differs, seeds are sealed again as `docs/OPERATIONS.md` (Upgrade) says.
- The console log API changes (ADR 0115, ADR 0116). `GET /v1/machines/{id}/logs` answers the newest lines of the app view by default: kernel and `[briqyard]` runtime lines leave it, and `view=runtime` returns them (`--view runtime` in the CLI). A page answers `{lines, before, after, hasOlder, hasNewer}`: the `next` field is replaced by the `before` and `after` cursors, and `limit` defaults to 200 (at most 1000). `since` now belongs to a follow only: on a page it is `400 invalid`. A caller that pages with `since`, reads `next`, expects the start of the console by default, or greps runtime lines in the default view must change. A machine booted by an older daemon keeps a mixed console until its next boot.
- Cloning a named snapshot no longer holds the seed's lock for the clone: creates from one seed run their clones in parallel. No action is needed.
- Sealed seeds stay usable after a reboot on the same kernel: recovery and start no longer compare the artifact's device number, which ZFS changes at each mount. Existing manifests are expected to verify at the next daemon start, with no reseal; the tests cover this with a changed device number, not yet a real host reboot. A reboot that changes the kernel release, the Firecracker or kernel binary, or the init digest still refuses the seed, by design: reseal after such an upgrade. A file-level restore (rsync, tar) changes the inode and is refused too (`zfs send/receive` keeps it), and a seed whose builder runs an older guest init still fails at restart (`template_builder_ready`).

### Documentation

- ADR 0113 assumes one host for the fleet and the edge (#183) ([fd628841](https://github.com/briq-cloud/briqyard/commit/fd6288412004c14c4cc3e25d481512775c1f94ea))


### Features

- page the console from the tail with before and after cursors (#182) ([ee4da888](https://github.com/briq-cloud/briqyard/commit/ee4da888a1d1e51730e51b3c86b92207147303a6))


### Fixes

- separate app and runtime console output at capture (#179) ([ce421728](https://github.com/briq-cloud/briqyard/commit/ce421728ecfbb0608d1e3c8a46ac7d643217494e))

- keep sealed seeds usable after a reboot (#185) ([34d42fc2](https://github.com/briq-cloud/briqyard/commit/34d42fc2bbde7719ca79f852e5c5e5be7ebe9f36))


### Performance

- clone a named snapshot outside the seed's lock (#181) ([1989dbad](https://github.com/briq-cloud/briqyard/commit/1989dbad4a0ebb2a5d8ec1fef2300af7db7ab8e4))

## 0.1.29 — 2026-11-06

### Upgrade notes

- The init's digest does not change with this release (ADR 0101): seeds sealed under v0.1.28 stay valid. A host coming from before v0.1.28 still follows that release's note.
- A listing without `partial=true` behaves as before; a caller opts in (ADR 0114). No action is needed.

### Features

- list machines partially when the caller asks (#178) ([c711186d](https://github.com/briq-cloud/briqyard/commit/c711186db52a833c18b742a96402089bf9f01976))

## 0.1.28 — 2026-11-05

### Upgrade notes

- The init's digest changes with this release: #176 changes the release profile of `sha2`, which the init uses (ADR 0101). Behaviour does not change. Every seed sealed before it is refused until it is sealed again, in the order `docs/OPERATIONS.md` gives (Upgrade). Before the host upgrades, set each recipe's `init_sha256`, and `templates.init_ready_init_sha256` if the configuration has it, to the digest in the `briqyard-init-linux-<arch>` line of `SHA256SUMS`: with only old values the host reports no named-memory profile after its upgrade.
- A host on a private network gets what it got before; WireGuard applies only to the hosts in `bootstrap.wireguard.hosts` (ADR 0113). A bootstrap now retries a pool-key request that fails transiently, up to three times. The fleet writes `published-keys.json` in its state directory. None of these needs an action.

### Features

- join the host plane over WireGuard when a server has no private network (#173) ([a7fb3331](https://github.com/briq-cloud/briqyard/commit/a7fb333151ee949757a461bff4a8f56040156df3))


### Fixes

- check the files the configuration names (#174) ([d1fbe120](https://github.com/briq-cloud/briqyard/commit/d1fbe1202c9eaf066503450fc8be95e81fbfea16))

- a pool key the store acknowledged survives a fleet restart (#175) ([2a0fd24e](https://github.com/briq-cloud/briqyard/commit/2a0fd24e1f35c7ce188190e149f11f34511055d3))


### Performance

- optimize sha2 for speed in release builds (#176) ([fa01fa59](https://github.com/briq-cloud/briqyard/commit/fa01fa5910b773e1ecaa6b20bae586ac31277dc3))

## 0.1.27 — 2026-11-05

### Documentation

- record the nested suites at 8 vCPUs, alerts and qualification included (#169) ([3bcedea3](https://github.com/briq-cloud/briqyard/commit/3bcedea3546c3209fd52377a08506b40d29e75ee))


### Fixes

- serve before sweeping idle cgroups (#153) ([aa0df9d9](https://github.com/briq-cloud/briqyard/commit/aa0df9d9a176632b98ac968b651e864f109c5ef7))

- spawn host helpers through choom so std uses posix_spawn (#168) ([ffd995b8](https://github.com/briq-cloud/briqyard/commit/ffd995b8cfdf3010439bf71ebf262ba19840b760))


### Maintenance

- test the upgrade from the previous release on a host with history (#152) ([05a49b3c](https://github.com/briq-cloud/briqyard/commit/05a49b3c682d6f93e38287123ec36423aba8ff7b))

## 0.1.26 — 2026-11-05

### Fixes

- a temp directory named with "ok" does not fail the bootstrap test (#163) ([f602f3cd](https://github.com/briq-cloud/briqyard/commit/f602f3cd1e374fe564826cb055ddbfb85053e7c9))

- do not write a registry version for every heartbeat (#166) ([f80bc4a7](https://github.com/briq-cloud/briqyard/commit/f80bc4a7017965a40ae15aadf72c8e8db5cc4384))


### Maintenance

- build once per cache, skip native on drafts (#160) ([82d9007d](https://github.com/briq-cloud/briqyard/commit/82d9007da77bd5266164b0d71924e329192eb923))

- run scale on its own runner, 200 idle leaves in the e2e hand-over (#161) ([d46c2e2a](https://github.com/briq-cloud/briqyard/commit/d46c2e2a65dfd5e282fae9217442b75365bf8327))

- run alerts and monitoring only when something they read changed (#162) ([e118ef60](https://github.com/briq-cloud/briqyard/commit/e118ef600e3b951f8ab7f10a8df067960efbf654))

- a stalled mirror does not hold up two-hosts; record the measured times (#165) ([1d3e76c7](https://github.com/briq-cloud/briqyard/commit/1d3e76c7a0f0bce49be928535cda1adca5de9697))

## 0.1.25 — 2026-11-04

### Features

- report each host's disk in the host listing (#156) ([fce11c0a](https://github.com/briq-cloud/briqyard/commit/fce11c0a8a994311e8eaf4c5d93092a01f5239de))


### Fixes

- a full disk is not an unreported one (#157) ([fcd83d20](https://github.com/briq-cloud/briqyard/commit/fcd83d20d0a311ea40fadc952a7d96015d01a2b2))

- a changed webhook reaches Grafana (#158) ([3f768288](https://github.com/briq-cloud/briqyard/commit/3f768288d5382a2c3e19d3941cc142408b800918))

## 0.1.24 — 2026-11-04

### Documentation

- record the ruleset that protects main (#151) ([4e456aa8](https://github.com/briq-cloud/briqyard/commit/4e456aa8d44de2ad099da06d35a87cc06577c5d4))


### Fixes

- a backup's missing key is a typed error, not a 500 with the fleet's address (#150) ([9ac0a2e2](https://github.com/briq-cloud/briqyard/commit/9ac0a2e29796ad18cec8203d265fea22a9d12772))

- count a host's capacity refusals (#154) ([5d33f6d3](https://github.com/briq-cloud/briqyard/commit/5d33f6d3ca77e863abdd1426e530e02d37112ced))


### Maintenance

- stop the daemon before making known machines' leaves (#149) ([22ca2593](https://github.com/briq-cloud/briqyard/commit/22ca2593fc31ac5fdd61b3923849ec1a337e0d06))

- qualify restore with a real workload (#147) ([b4923ea1](https://github.com/briq-cloud/briqyard/commit/b4923ea187117b12bb18f10fc1a19c23ec136d5e))

## 0.1.23 — 2026-11-04

### Upgrade notes

- The init is unchanged from 0.1.21 (ADR 0101): seeds are not sealed again. Confirm it against the `briqyard-init-linux-<arch>` line of `SHA256SUMS`.
- A clean start is unaffected. A start that finds a helper left by a crashed daemon waits up to 10 s for it, before inventory (ADR 0102). If a member stays, the host still refuses placement with `recovery_unresolved`, naming its pid, exe and state, and running machines keep serving; when the member goes, the daemon exits so that systemd runs the whole barrier again. A helper stuck in the kernel needs an operator: `docs/OPERATIONS.md`.

### Fixes

- a helper left by a crashed daemon does not refuse the host (#145) ([b64fcb14](https://github.com/briq-cloud/briqyard/commit/b64fcb1425fc3679cc17a739384d94732b51045a))

## 0.1.22 — 2026-11-04

### Upgrade notes

- The init is unchanged from 0.1.21 (ADR 0101): seeds are not sealed again. Confirm it against the `briqyard-init-linux-<arch>` line of `SHA256SUMS`.
- The `consistency` value `crash` is now `unsynced`, in requests, responses and metric labels. Records already stored keep loading and read as `unsynced`; a request that sends `crash` gets a 400.
- The first start after upgrading from a release before 0.1.20 sweeps its leftover cgroup leaves: linear, about 50 ms a leaf, up to 5 minutes observed. The API and in-process ingress are down meanwhile; machines keep running. A host that already ran 0.1.20 or later has paid this.

### Documentation

- make AGENTS.md the canonical agent guidance (#141) ([bc30466a](https://github.com/briq-cloud/briqyard/commit/bc30466a820e152240331fbcaff0e757166f018a))


### Fixes

- remove a VMM's cgroup leaf when it goes (#139) ([f75f0bb2](https://github.com/briq-cloud/briqyard/commit/f75f0bb2c00a26cc06da425934f64da5fca87e3e))

- remove the stream of a backup that never finished (#138) ([f4939302](https://github.com/briq-cloud/briqyard/commit/f49393023a254e2d43594724ab609f0468f140e1))


### Maintenance

- make the pressure and backup-cut checks deterministic (#143) ([01f5c9f6](https://github.com/briq-cloud/briqyard/commit/01f5c9f65007d9a8b5aa587e451f682c02dd4bc1))

- call a copy without a sync unsynced (#144) ([77c5ae2d](https://github.com/briq-cloud/briqyard/commit/77c5ae2d7d7bf906893dee3f7bcfe1f38476bdf5))

## 0.1.21 — 2026-11-04

### Upgrade notes

- The init's digest changes once more with this release (ADR 0101): every seed sealed before it is refused until it is sealed again, in the order `docs/OPERATIONS.md` gives (Upgrade). From this release on, the digest changes only with the init's code, its dependencies, the toolchain, the target or the release profile. A seed also binds the image, the kernel, the VMM, the CPU template and the sizes: a release that changes none of these and leaves the digest alone keeps its seeds.
- A guest's `init_version` is now the guest protocol version, not the release.
- The `nested` class's kernel changes (`BRIDGE_NETFILTER` as a module): a host serving the class gets it by this upgrade.

### Fixes

- report a VMM killed over its memory ceiling (#132) ([64c53039](https://github.com/briq-cloud/briqyard/commit/64c53039459dd8fd2ce52706a2be2d87a3eb2c6b))

- br_netfilter is a module in the nested kernel ([4d22f944](https://github.com/briq-cloud/briqyard/commit/4d22f944d9f396b850923b85bdb01fd29efd8031))

- a fake zfs started after its parent exited ends too ([8d89b3af](https://github.com/briq-cloud/briqyard/commit/8d89b3affef07e34115c9ab4cd7f616afea4d698))

- a fork keeps the source's command unless the request sets one (#135) ([e48b6bb5](https://github.com/briq-cloud/briqyard/commit/e48b6bb5d4230af8ead572e382767f54784f2362))

- restrict workflow token permissions (#137) ([75c8e9e2](https://github.com/briq-cloud/briqyard/commit/75c8e9e2f04fda9502e69a39c15adea3d324298b))

- the init's digest changes only when the init does ([6dad7483](https://github.com/briq-cloud/briqyard/commit/6dad74831b4b243713bb7b01895dbe51eb0cd332))

- ADR 0101, what the digest depends on, gate rules, a workspace() test ([ffd7f042](https://github.com/briq-cloud/briqyard/commit/ffd7f042470c3c003fc01c401d225dd77d42716a))


### Maintenance

- chaos, isolation and OOM qualification (#129) ([4ba56103](https://github.com/briq-cloud/briqyard/commit/4ba5610326c9f66cc014a4b7188e9d8fb4ffb114))

## 0.1.20 — 2026-11-04

### Upgrade notes

Read these before rolling the release. The procedure is [Upgrade](https://github.com/briq-cloud/briqyard/blob/v0.1.20/docs/OPERATIONS.md#upgrade), and the notes of v0.1.19 still apply to a host coming from an earlier release.

- **Startup barrier on hosts with thousands of idle machine cgroups.** A host upgraded in place can hold thousands of empty machine cgroups left by machines that are gone. The barrier now accepts up to 65,536 of them, and so does the bound on recorded machines. The first start after the upgrade removes the idle ones, logging each orphan at `debug`. A v0.1.19 daemon on such a host stays `recovery_unresolved` and starts no machine until this release is installed.
- **Filesystem-consistent copies** (ADR 0092, the copy integration). A disk snapshot, backup or fork of a running machine now freezes the guest's filesystems around the disk copy by default, and syncs before a memory snapshot. The result says what it got: `consistency` is `filesystem`, `synced` or `crash` on snapshots, backups and forked machines. A busy source pays more than an idle one (about 450-600 ms added on a 4-vCPU bench, against about 42 ms idle; relative figures, not guarantees). Send `consistency: "crash"` on a request to skip the sync and freeze and accept a crash-consistent copy. A machine whose root disk was made before the guest init gained these operations reports `crash` with `init_too_old` until its root disk is made again.
- **The guest init digest may change with this release.** A host whose `templates.sandbox_recipes[*].init_sha256` (and `templates.init_ready_init_sha256`, if set) names the init must carry the new digest before the upgrade, as for v0.1.19: take it from the `briqyard-init-linux-x86_64` line of `SHA256SUMS-x86_64`. Otherwise the host stops advertising `sandbox-ready-v1` after the upgrade. When the digest changes, root disks, seeds and warm templates are made again and seeds sealed before are refused, not booted cold: follow the roll order in [Upgrade](https://github.com/briq-cloud/briqyard/blob/v0.1.20/docs/OPERATIONS.md#upgrade) and [Sandbox seeds](https://github.com/briq-cloud/briqyard/blob/v0.1.20/docs/SANDBOX-SEEDS.md).

### Features

- freeze a guest's filesystems around a disk copy (#127) ([f46e51f4](https://github.com/briq-cloud/briqyard/commit/f46e51f4a7b900bd16fb458b5b41ba476b5d7a08))


### Fixes

- a host with thousands of idle machine cgroups passes the startup barrier (#134) ([98f2c65c](https://github.com/briq-cloud/briqyard/commit/98f2c65c6382ef4c4bc17ece0dafcc8848678547))


### Maintenance

- judge daemon memory by its trend over cycles (#130) ([4a63d752](https://github.com/briq-cloud/briqyard/commit/4a63d752eea1d858c7b260b1c5806da47be56280))

## 0.1.19 — 2026-11-04

### Upgrade notes

Read these before rolling the release. The procedure is [Upgrade](https://github.com/briq-cloud/briqyard/blob/v0.1.19/docs/OPERATIONS.md#upgrade).

- **Every root disk, seed and warm template is made again.** The guest init changes (the CPU template, ADR 0087, and filesystem sync and freeze, ADR 0092), and its digest is part of the image key. Suspended machines, warm slots and seeds made before the upgrade are cold-only: no warm hit until the pools refill with the new identity.
- **A seed sealed before this release is refused, not booted cold.** A create naming an old-generation seed fails until the seed is sealed again (ADR 0087, ADR 0076). A control plane that names seeds rolls in three steps: stop naming them (its creates boot cold), upgrade the hosts and seal and qualify the seeds again, then name the new ones. Order and commands: [Upgrade](https://github.com/briq-cloud/briqyard/blob/v0.1.19/docs/OPERATIONS.md#upgrade) and [Sandbox seeds](https://github.com/briq-cloud/briqyard/blob/v0.1.19/docs/SANDBOX-SEEDS.md).
- **Guests have no virtualization extensions** (ADR 0087). A guest that used VMX or SVM loses it at its next cold boot. A machine that needs `/dev/kvm` asks for the `nested` runtime class.
- **Runtime classes are off by default** (ADR 0088). A host serves only the `default` class until it is upgraded with `--runtime-class nested`, which also needs KVM's `nested` parameter on (a reboot when it was off). A nested machine resumes nothing: every start is a cold boot. Existing configurations are unchanged. The release workflow builds the class's kernel and ZFS modules for x86_64 and attaches them with their source links.
- **Memory prerequisites and the unit change** (ADR 0084, ADR 0065). A VMM's memory is contained in its own cgroup and the host reserves the VMM's physical ceiling for every machine, assigned runs included. The installer (the upgrade path) rewrites `briqyardd.service` and `briqyard-fleet.service` with `OOMScoreAdjust=-900` and `OOMPolicy=continue`, turns swap off, stops and masks KSM and `systemd-oomd`, and sets the ZFS ARC ceiling. It refuses to continue while swap or KSM holds pages: drain the host first. A binary replaced by hand without the installer leaves the host with `memory_protection` true: it serves its machines and takes nothing new.
- **`physical capacity` refusal.** `memory_mb` plus `capacity.reserved_memory_mb` plus the ZFS cache ceiling must fit in physical memory; otherwise the host takes nothing new (`memory_protection`: `capacity_exceeds_physical_memory`, with the figures in the daemon log). Lower `memory_mb` or the reservation, or leave `memory_mb` unset.
- **Quiet boot.** The guest kernel console shows errors, panics and the OOM kill line only. Add `loglevel=7` to the kernel arguments to restore the rest on a host being debugged (ADR 0093). Readiness is noticed within 5 ms instead of 100 ms. Saved snapshots resume with the command line they were taken with.
- **Volume-free seeds** (ADR 0091). A recipe may declare `volume_gb: 0`; one image and size can be approved with and without a volume. The builder request now names its volume (`volume: {size_gb, mount: "/work"}`), and omitting it builds the volume-free shape: a request that relied on the recipe's volume is refused until it names one. Run journals of volume-free machines cannot be loaded by a previous-release daemon.
- **Filesystem-consistent copies, first part** (ADR 0092). The guest init gains freeze, thaw and sync operations, and a seed is sealed after a sync. Snapshots, backups and forks do not use them yet and still take crash-consistent copies.
- **Rollback.** Use the installer's retained set (`/etc/briqyard/rollback.<suffix>`) with a compatible release, as described in [Upgrade](https://github.com/briq-cloud/briqyard/blob/v0.1.19/docs/OPERATIONS.md#upgrade).

### Documentation

- 0088 runtime classes, and a nested class with /dev/kvm ([fdcc6751](https://github.com/briq-cloud/briqyard/commit/fdcc67514e729d2c8807080c09903906283303c0))

- 0088 matches the kernel build and the code (kernel options, drive slot, bad_state) ([2cbeb952](https://github.com/briq-cloud/briqyard/commit/2cbeb952994ef5cb0199dbc1deedbab6a4db3f4a))

- runtime classes (ARCHITECTURE, OPERATIONS, KUBERNETES-MAP, ADR index, counts) ([7321bb05](https://github.com/briq-cloud/briqyard/commit/7321bb05c110964083f3288f8006f779085b3be2))

- the index in order ([f8518e06](https://github.com/briq-cloud/briqyard/commit/f8518e063ab496593e2d4e361838b49bcbe650f3))

- enabling a class with KVM's nested off, the reboot's steps ([425c7e6b](https://github.com/briq-cloud/briqyard/commit/425c7e6bfc58ddde6429fdb109d604ce5f999ec6))


### Features

- build the nested class's guest kernel and ZFS modules ([7cca2cdb](https://github.com/briq-cloud/briqyard/commit/7cca2cdbf0b9a49486b14f0a5617da28ab4bda1a))

- no virtualization extensions in guests ([53f174ef](https://github.com/briq-cloud/briqyard/commit/53f174ef00ffe6fd23653645bb0dc9c42f468735))

- reconcile PR101 changes with v0.1.18 (#108) ([6eb7c20e](https://github.com/briq-cloud/briqyard/commit/6eb7c20ef8b34ef5f288ee1a3aa795dade5e6718))

- sandbox seeds without a data volume (#116) ([90cbcba5](https://github.com/briq-cloud/briqyard/commit/90cbcba580d43fd0a4b15cd960a80390f431abd4))

- report backup failures and capacity refusals (#103) ([853d1144](https://github.com/briq-cloud/briqyard/commit/853d1144164b0bda2e139f8634d70510599fee76))

- add bounded read-only object census (#109) ([6847144a](https://github.com/briq-cloud/briqyard/commit/6847144a0e6a02672e33c1cde96de9878a9eb390))

- runtime_class on machines, runtime_classes on hosts ([2933cab0](https://github.com/briq-cloud/briqyard/commit/2933cab07d3a0fbe89a402e0a891fb6ccb7bc02c))

- runtime classes, and a nested class booted without the CPU template ([aacc4a7b](https://github.com/briq-cloud/briqyard/commit/aacc4a7b63bd198342dc1cf319a76d1c0329e78d))

- place by runtime class ([05333171](https://github.com/briq-cloud/briqyard/commit/053331718c5aa1ac8731692004292d00c72fb847))

- CLASS in machine ls, --runtime-class, classes in host ls; doctor allows nested on a nested host ([2a669b87](https://github.com/briq-cloud/briqyard/commit/2a669b8723225d63a297a62540b3dd2aaebefe63))

- BRIQYARD_RUNTIME_CLASSES=nested in the bootstrap, a runtime classes section in the e2e suite ([1ee18bdd](https://github.com/briq-cloud/briqyard/commit/1ee18bdd44f6c8c14969961dfd815df47e87d1c4))

- expose cached registry backup observations (#105) ([440be328](https://github.com/briq-cloud/briqyard/commit/440be328eef1a4267f82eafc863c0df4bc3a0905))

- sync and freeze a guest's filesystems, sync before a seal (#122) ([5e4d04a0](https://github.com/briq-cloud/briqyard/commit/5e4d04a0a21e842203d0d5251ca8a1e8bf477aa8))

- first-enable a runtime class through a host upgrade ([341173da](https://github.com/briq-cloud/briqyard/commit/341173dae8e7eca7fffd24d16771b2d54a1ebf39))

- contain VMM memory and reserve physical capacity (#102) ([fca50022](https://github.com/briq-cloud/briqyard/commit/fca50022bf3888887827f078035610f277197987))


### Fixes

- zero the change times in the modules image ([077c0c28](https://github.com/briq-cloud/briqyard/commit/077c0c289508f998857973486ed6df90e89a8ee3))

- fail the workflow when the build or the smoke fails ([c31083fc](https://github.com/briq-cloud/briqyard/commit/c31083fc9ac90f944bd1ee0c77ed4d9205e6277c))

- give mke2fs a non-zero fake time ([dd537d09](https://github.com/briq-cloud/briqyard/commit/dd537d09aed7730e92a225b711650ea48792019c))

- the smoke gates the release, source links in the notes ([4c12969c](https://github.com/briq-cloud/briqyard/commit/4c12969cb65474066b8e6aaca24daab7f75fc47d))

- CPUID read builds on every toolchain; e2e negates inside the guest ([72eabe09](https://github.com/briq-cloud/briqyard/commit/72eabe09a204a3e93146bf5c19796c4ebaaf52fe))

- let a non-root app open its console (#115) ([d943ee1d](https://github.com/briq-cloud/briqyard/commit/d943ee1d1ab7a93892b0497de9b72910c06dfb68))

- retry a vsock handshake that is reset, answer 409 when it stays reset (#117) ([81fe6490](https://github.com/briq-cloud/briqyard/commit/81fe649092f56b572da70da58fc414ca43fea8d7))

- retain registry publication ownership (#104) ([68fe1d48](https://github.com/briq-cloud/briqyard/commit/68fe1d48c4f1947c03aaca8b6dfc61ae739ac0cc))

- review of the runtime classes (upgrade keeps nested, modules on resume, restore by class) ([291b6c9e](https://github.com/briq-cloud/briqyard/commit/291b6c9e9cb844fb3304f7f1a0ed612b71d554af))


### Maintenance

- drop the change-time rewrite of the modules image ([8fd9fdad](https://github.com/briq-cloud/briqyard/commit/8fd9fdada05c0c868780482badb925668fabb08c))

- run the native suites on hosted KVM runners (#112) ([fd9ec193](https://github.com/briq-cloud/briqyard/commit/fd9ec193c6b512a214c99cc1a07555c08870fdf8))

- run the two-host suites on hosted KVM runners (#119) ([3139cae4](https://github.com/briq-cloud/briqyard/commit/3139cae4a682e6cc63be766ff6c73d1c2d9432f3))

- print the machines' consoles when a churn cycle fails (#121) ([c92b6dab](https://github.com/briq-cloud/briqyard/commit/c92b6dab02a7b61ea0a11493604e3ba0dbe443e6))

- the runtime class is part of the placement policy ([ca66f043](https://github.com/briq-cloud/briqyard/commit/ca66f04358fb14dfb0b49f6a4c13976c52f5a8dd))

- runtime class fixes (default class in the table, no class for a fork naming default, bootstrap installer tests) ([cd7d5ae7](https://github.com/briq-cloud/briqyard/commit/cd7d5ae70ad53889c3d43101ffd68370013fd578))

- config_drive takes the class's modules mount ([4bbfe8a2](https://github.com/briq-cloud/briqyard/commit/4bbfe8a2d7dc862677195c66c642b50c594a68c1))

- wait for the second host's own daemon before probing it (#124) ([9b947f82](https://github.com/briq-cloud/briqyard/commit/9b947f82f87461f4ec3002fbea4653111a8deb27))


### Performance

- notice guest readiness without polling delay and keep kernel messages off the serial console (#123) ([4825d4e7](https://github.com/briq-cloud/briqyard/commit/4825d4e7ba719507cb278a321b8987f87f67dd9a))

## 0.1.18 — 2026-11-03

### Documentation

- link contributor release and upgrade procedures ([8d5ef8e6](https://github.com/briq-cloud/briqyard/commit/8d5ef8e6504bb3586c0c4d83537e632a92217a66))

- clarify release and upgrade instructions ([8e7a4b1b](https://github.com/briq-cloud/briqyard/commit/8e7a4b1b0ba820fbd4bddf5e913e10e599c080d2))


### Features

- route sandbox creates through ready unbound slots (#106) ([14446432](https://github.com/briq-cloud/briqyard/commit/14446432eeac33db01c19dcced6a5b4d239ab586))


### Maintenance

- automate changelog preparation ([c409fa19](https://github.com/briq-cloud/briqyard/commit/c409fa19d97ad3e6d45f3e5dd38b771b56a33237))

## 0.1.17 — 2026-11-02

- Add acknowledged, cancellable exec streams across the daemon and guest init.
- Return a stable `unsupported` terminal code when the running guest lacks exec-stream capability.
- Require observed host telemetry before deriving zero-valued period usage.
- Bound stress runs and verify resource ownership.
