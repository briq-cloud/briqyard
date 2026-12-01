# ADR 0154: The host kernel is held; a kernel change is an operator step

Date: 2026-12-01 · Status: proposed · Complements: [ADR 0050](0050-no-unplanned-restarts.md) (no restart or reboot outside a planned upgrade), [ADR 0087](0087-no-virtualization-extensions-in-guests.md) (the boot identity)

## Context

A sealed memory template records its boot identity: the guest kernel and VMM digests, the device profile, the CPU template and the host kernel (`/proc/sys/kernel/osrelease`, `BootIdentity.host_kernel`). A clone from a template is refused unless the template's identity equals the host's current one (`memory template boot identity is incompatible`, 400). The refusal is deliberate: guest memory restored under a different host kernel is not safe. A template also names the host's CPU fingerprint and the init's digest, and a mismatch there is refused earlier (`memory template provenance/profile is incompatible`).

Hosts run Ubuntu with unattended upgrades on ([ADR 0050](0050-no-unplanned-restarts.md)). A kernel update lands on disk with no restart, and waits for the next reboot, which can be anyone's: a planned drain, a provider intervention, a panic. That reboot comes up on the new kernel, and every seed sealed on the host is refused. Neither the daemon nor the fleet logs the refusal, and a seed's `ready` is false either way, so it shows only as failing creates.

On real hosts, a kernel update was installed seven days before the first reboot that moved the kernel. After that reboot, every clone from the host's seeds was refused until they were sealed again.

## Decision

**The bootstrap holds the kernel packages**, on every run, before its first `apt-get`: `apt-mark hold` on the installed packages of the running flavour (`linux-<flavour>`, `linux-image-<flavour>`, `linux-headers-<flavour>`, and their `-hwe-<version>` forms) and on the running kernel's `linux-image-<release>`, `linux-image-unsigned-<release>` and `linux-modules-<release>`. It checks `apt-mark showhold` afterwards and fails if one is missing. A newer kernel already installed (`/boot/vmlinuz-*`) is a warning, because the next reboot boots it.

**A kernel change is a planned step**, on a drained host: unhold, upgrade, reboot, bootstrap again (it holds the new kernel), then seal the host's memory templates again ([OPERATIONS.md](../OPERATIONS.md#upgrade), A host kernel change).

Why a hold, and not `Unattended-Upgrade::Package-Blacklist`:

- **It covers every way a kernel arrives.** A hold is in dpkg's state, and apt, apt-get, aptitude and unattended-upgrades all keep a held package where it is. A blacklist only applies to unattended-upgrades: an `apt upgrade` run by hand would install the kernel.
- **It does not depend on a configuration file.** A package update that rewrites `50unattended-upgrades`, or a drop-in that sorts after ours, can undo a blacklist. A hold changes only with `apt-mark unhold`.
- **It blocks only the kernel.** A blacklist regex wide enough for every kernel flavour (`linux-`) also stops `linux-firmware` and `linux-libc-dev`; holding the metapackages leaves firmware, microcode and library security updates flowing.
- **It is idempotent.** Holding a held package changes nothing, and a re-run also holds a metapackage installed since.

Holding the metapackages is what stops the update: a new kernel is a new package name (`linux-image-7.0.0-45-generic`), installed only because the metapackage's version moved and now depends on it. The versioned packages of the running kernel are held too, so they cannot be replaced or removed by an `apt` upgrade.

## Consequences

- A reboot, planned or not, comes up on the kernel the seeds were sealed under, and a kernel change is a step an operator takes with the reseal in it.
- A host does not get kernel security fixes until an operator moves it. Kernel updates become part of the host maintenance, drained one host at a time, and the fleet must not wait long between them.
- A host installed before this ADR gets the hold at its next bootstrap (`host upgrade`) or by hand (OPERATIONS.md). A kernel that is already installed and unbooted is not removed: the bootstrap warns.
- Not decided here: logging the refusal in the daemon, marking an incompatible seed in the fleet view, a seed-health probe in qualification, and a cold-boot fallback. They are runtime changes with their own ADRs.
- Reopen if the boot identity stops including the host kernel, or if hosts boot a kernel that apt does not install.
