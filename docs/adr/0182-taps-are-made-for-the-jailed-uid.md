# ADR 0182: A machine's TAP is made for the uid its Firecracker runs as

Date: 2026-12-19 · Status: accepted

## Context

The daemon makes a machine's TAP with `ip tuntap add dev <tap> mode tap vnet_hdr`, which leaves it without an owner, and the jailer then runs Firecracker as the machine's own uid (`jail_uid`, ADR 0001) with its capabilities dropped. Firecracker opens the TAP by name and attaches with `TUNSETIFF`.

Kernels that carry the fix of CVE-2026-99281 (`tun: Require CAP_NET_ADMIN to attach to an ownerless device`) refuse that attach to a process without `CAP_NET_ADMIN`: Firecracker's `PUT /network-interfaces` answers 400 `Open tap device failed ... Operation not permitted`, and the machine does not start. GitHub's ubuntu-26.04 runner image (kernel 7.0.0-1024-azure) has the fix, and the upgrade test failed there on the previous release's daemon. A host takes the fix with its next kernel update.

## Decision

Every TAP the daemon makes is made `user <uid> group <gid>`, the uid and gid of the machine's jail (`Manager::tap_owner`, from `jail_for`: its launch identity when it has one, else `jail_uid`). A machine that runs unjailed (no `jailer` configured) has no owner given: Firecracker runs as the daemon's user. `CAP_NET_ADMIN` is not granted to the jailed process: an owner is the narrower grant, because only that machine's own uid may attach to its TAP.

Both creation paths take the owner: `Net::quarantine` and `Net::attach`. Neither reuses an existing TAP: each deletes a link of that name first, so a TAP made by an older daemon, without an owner, is replaced at the machine's next boot, and the daemon never has to change one in place. An ordinary running machine keeps the TAP it already attached to and needs nothing at a daemon hand-over. (An assigned run's recovery and adoption already replace its TAP before adopting the live VMM, whatever the owner; that predates this ADR, is on the default-off unbound path, and is tracked on its own.)

## Consequences

- A host on a patched kernel starts machines. On an unpatched kernel the owner is simply a tighter, valid setting.
- A rollback to an older daemon makes ownerless TAPs again, as before: it works on a host that has not taken the fix.
- `hack/native-ci-nested-inner.sh` probes `ip tuntap add` as root only to prove the capability; it attaches nothing and is unchanged.

## Tests

`netw/host.rs`: the `ip tuntap` arguments with and without an owner. `machine/tests/network.rs`: a jailed machine's TAP is made for its jail uid at create and at the next start; an unjailed one has none. What the tests do not prove is a boot on a patched kernel. The native suites boot jailed machines with these flags on ubuntu-24.04 (not patched). The upgrade test on ubuntu-26.04 cannot be that check for a release whose previous release still makes ownerless TAPs: that daemon cannot start a machine there, so the test stops before it reaches the candidate. The first release with this change, once it is the `previous` release, closes the gap.
