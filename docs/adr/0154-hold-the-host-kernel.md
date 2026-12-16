# ADR 0154: The kernel and microcode packages are held; changing them is an operator step

Date: 2026-12-01 · Status: proposed · Complements: [ADR 0050](0050-no-unplanned-restarts.md) (no restart or reboot outside a planned upgrade), [ADR 0087](0087-no-virtualization-extensions-in-guests.md) (the boot identity)

## Context

A sealed memory template records its boot identity: the guest kernel and VMM digests, the device profile, the CPU template and the host kernel (`/proc/sys/kernel/osrelease`, `BootIdentity.host_kernel`). It also records the host's CPU fingerprint, a hash of the model, stepping, flags and microcode lines of `/proc/cpuinfo` (`cpu_fingerprint`), and the init's digest. A clone is refused unless all of them equal the host's current ones: `memory template provenance/profile is incompatible` for the CPU fingerprint and the init, `memory template boot identity is incompatible` for the boot identity (400). The refusal is deliberate: guest memory restored under another host kernel or CPU state is not safe.

Hosts run Ubuntu with unattended upgrades on ([ADR 0050](0050-no-unplanned-restarts.md)). A kernel update lands on disk with no restart, and waits for the next reboot, which can be anyone's: a planned drain, a provider intervention, a panic. That reboot comes up on the new kernel, and every seed sealed on the host is refused. A microcode package update does the same through the fingerprint: the microcode is loaded early in the boot, so the next reboot reads another revision. Neither the daemon nor the fleet logs the refusal, and a seed's `ready` is false either way, so it shows only as failing creates.

On real hosts, a kernel update was installed seven days before the first reboot that moved the kernel. After that reboot, every clone from the host's seeds was refused until they were sealed again.

## Decision

**The bootstrap holds the packages that select a kernel or microcode**, on every run, before its first `apt-get` and again checked at its end: `apt-mark hold` on the installed `linux-` packages that depend on a versioned kernel package (`linux-image-<release>`, `linux-image-unsigned-`, `linux-modules-`, `linux-modules-extra-` or `linux-headers-`), directly or through another such package. That follows what a metapackage installs, not its name: on Ubuntu, `linux-image-virtual` depends on a `-generic` image, so a name derived from the running release's suffix would miss it. GA, `-hwe-<version>` and `-edge` metapackages are all found that way, and a package that only builds against the kernel (`zfs-dkms`) is not. It also holds the running release's own `linux-image-`, `linux-image-unsigned-`, `linux-modules-`, `linux-modules-extra-` and `linux-headers-` packages, and `intel-microcode` and `amd64-microcode`. It checks `apt-mark showhold` afterwards and fails if one is missing. A failure to list the packages or to read `/boot` fails the run: it is never read as an empty host. A kernel installed beyond the running one (`/boot/vmlinuz-*`) is a warning, at the start and again at the end of the run, because the next reboot boots it.

**A running update is waited for, not raced.** Before it holds or unholds, the bootstrap waits up to ten minutes for `apt-daily-upgrade.service` (the unattended-upgrades run) to end, because an update already running has planned its transaction before the hold and can still install a kernel through it. `upgrade` installs with `DPkg::Lock::Timeout`. An update that starts between that check and the hold is not prevented: that is detection, by the pending-kernel warning at the end of a bootstrap run and after `KERNEL_ONLY=hold`. Not reproduced against a real updater here.

**The hold releases what the previous release held.** The names held are recorded in `/etc/briqyard/kernel-holds`. The next hold releases the recorded names it no longer selects (the old release's own packages after a move), so old kernels can be removed; a package held before the bootstrap came (a fallback kernel an operator pinned) is not in the record, whatever later holds it again, and is never released. A hold made after the bootstrap recorded a package cannot be told from its own (dpkg keeps a flag, not an owner): the operator keeps such a package by deleting its line from the record before the next hold.

**One function selects the packages, and operators use it.** `KERNEL_ONLY=list|hold|upgrade` runs that selection on a host already installed, so no second list exists in a runbook. `upgrade` unholds them, installs them by name (not `apt-get upgrade`), and holds them again whether the install succeeded or not.

**A kernel or microcode change is a planned step**, on a drained host: `upgrade`, check the kernel the next reboot boots is the intended one, reboot, `hold`, then seal the host's memory templates again ([OPERATIONS.md](../OPERATIONS.md#upgrade), A host kernel change). A kernel already installed and pending is booted the same way, as a planned move (reboot, `hold`, reseal), not removed.

Why a hold, and not `Unattended-Upgrade::Package-Blacklist`:

- **It covers every way a package arrives.** A hold is in dpkg's state, and apt, apt-get, aptitude and unattended-upgrades all keep a held package where it is. A blacklist only applies to unattended-upgrades: an `apt upgrade` run by hand would install the kernel.
- **It does not depend on a configuration file.** A package update that rewrites `50unattended-upgrades`, or a drop-in that sorts after ours, can undo a blacklist. A hold changes only with `apt-mark unhold`.
- **It blocks only these packages.** A blacklist regex wide enough for every kernel flavour (`linux-`) also stops `linux-firmware` and `linux-libc-dev`; holding the selection leaves the other security updates flowing.
- **It is idempotent.** Holding a held package changes nothing, and a re-run also holds a package installed since.

Holding the metapackages is what stops the update: a new kernel is a new package name (`linux-image-7.0.0-45-generic`), installed only because the metapackage's version moved and now depends on it.

## Consequences

- The hold guarantees that apt, apt-get and unattended-upgrades do not change these packages. It does not guarantee that a reboot keeps the templates valid: the microcode can change with the firmware, the VMM and guest kernel digests are in the identity, and a package outside the selection that ships microcode is not held. A reseal is the remedy, and the daemon's refusal is still the only detection.
- A host does not get kernel or microcode security fixes until an operator moves it. These become part of the host maintenance, drained one host at a time, and the fleet must not wait long between them.
- A host installed before this ADR gets the hold at its next bootstrap (`host upgrade`) or with `KERNEL_ONLY=hold`. A kernel that is already installed and unbooted is not held back: the bootstrap warns, and the operator boots it as a planned step.
- Not decided here: logging the refusal in the daemon, marking an incompatible seed in the fleet view, a seed-health probe in qualification, and a cold-boot fallback. They are runtime changes with their own ADRs.
- Reopen if the boot identity stops including the host kernel or the microcode, or if hosts boot a kernel that apt does not install.
