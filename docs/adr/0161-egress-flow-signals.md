# ADR 0161: Egress flow signals per machine

Date: 2026-12-02 · Status: accepted

This ADR ships in two parts. The first is conditional quota writes (the version, `PUT .../quota/at/{version}`, the durability fence), event filters and the log's identity and cursor. The egress-signals PR follows with the `egress_signal` reasons, `/v1/egress-signals` and the metrics.

## Context

ADR 0018 limits what a machine sends to the internet (blocked ports, a connection rate, a bandwidth cap) and leaves the response to misuse to the control plane: "the control plane sets the limits per tenant and owns abuse response". To respond in time it needs to know, within a minute, that a machine floods or scans the internet: a flood or a scan gets the host's IP blocklisted, and the hosting provider can take the whole server down.

An operator sees bytes per machine (`briqyard_machine_internet_{in,out}_bytes_total`, ADR 0021) and drops (ADR 0018). A scan moves few bytes. What tells a scan or a flood from a busy machine is the shape of its traffic: new flows a second, how many distinct addresses and ports they reach, and packets a second. None of that is measured.

The runtime measures and signals; deciding what to do with a signal is the reader's.

## Decisions

### What is measured, and whose it is

Internet traffic only, the scope of ADR 0018: flows a machine opens through the host's NAT, never a tenant's bridged traffic, never the host's own services or a private network. `via` and `none` machines reach no NAT: what they send leaves through the tenant's gateway and is the gateway's.

**A flow carries its machine in its conntrack mark.** A machine's tag is a 31-bit number kept in its record from its start until it stops, and kept across a daemon hand-over with the machine it names. Tags are drawn in order from a high-water mark kept on disk, never recycled: a tag that named a stopped machine may still be in a queued event or an old flow's mark. Should the 2³¹ tags of a host ever run out, new starts are left unmeasured (no tag, no mark) rather than given a used one. `egress_tags` maps each running machine's address to its tag. In the forward chain, after the limits, one rule marks a flow leaving for the internet (not to a private network) on its first packet: `ct state new ct mark 0 … ct mark set ip saddr map @egress_tags`; the map's value is the tag with the high bit set. `ct mark 0` makes it the flow's first packet only: a retransmitted SYN, or any packet of a flow already marked, never rewrites a mark. The mark travels with every later packet and in the flow's `NEW` event, so attribution reads the tag, not the address: an event read after the address passed to another machine still names the machine that sent it, and a tag no running machine holds is counted nowhere. The bridge's MAC and address pins (`netw/nft/siblings.rs`) keep a guest from sending as another's address. No other code sets the conntrack mark today; this ADR takes all 32 bits.

**A daemon start restores the bindings before it measures.** The daemon first raises the allocation floor from all surviving records. It keeps only unambiguous running `address : tag` pairs for restoration. An assigned run must also pass its existing process checks before its binding is published. A running machine with no tag (one started by an older daemon) gets one then; flows it opened before are unmarked and not counted. A new start draws a new tag even if its inactive record still contains a valid tag. If no tag is available, the run remains unmeasured.

| Measure | Source | Series on `/metrics` |
|---|---|---|
| new flows | `egress_new_flows`, keyed by the full conntrack mark on the marking rule: counts first markings of eligible outbound conntrack entries at the forward hook, not confirmed connections or delivery; a retransmission of a marked entry is not counted | `briqyard_machine_internet_new_flows_total` (counter) |
| packets out | `egress_packets`, keyed by the full conntrack mark, matched on `ct direction original` after the marking rule and before `ct state established,related accept`: counts every original-direction packet of a live run's marked flow, first or later, once | `briqyard_machine_internet_out_packets_total` (counter) |
| distinct destination addresses | conntrack `NEW` events with the mark, per window | `briqyard_machine_internet_destinations{kind="address"}` (gauge, last exact window) |
| distinct destination ports | the same events: `(protocol, port)` pairs, per window | `briqyard_machine_internet_destinations{kind="port"}` (gauge, last exact window) |

The address map marks new flows; the two counter sets and their reads use the full mark, never the address. Reusing an address cannot charge an old flow's packets to a new run, even if its conntrack entry survives the restart. Each admitted attachment, including a clone or reconstructed binding, retains its cleanup mark until revocation succeeds. A machine record alone does not authorize deletion of counter rows. A known raw count contributes to the machine total even without a rate baseline. A stopped machine retains its last observed cumulative total until deletion. The existing `internet_out` and `internet_in` byte counters, and the usage they feed, are unchanged.

**Distinct destinations come from conntrack's `NEW` events, read on one netlink socket.** At the start of each window the daemon captures the live run tags. It keeps distinct destination addresses and `(protocol, port)` pairs only for those tags; before publishing it checks that the same run still owns the observation. A run that began partway through a window has no exact reading for that window.

Each set holds at most `max_tracked` (4096) entries and the two kinds share `max_tracked_host` (1,048,576) across machines. A raise requires a count strictly above its threshold. An enabled distinct threshold must be below `min(max_tracked, max_tracked_host - 1)`: even for one machine, one address and one port share the host budget. A zero threshold disables that signal.

Events belong to the window that reads them. The reader handles bounded batches as the socket becomes readable, without delaying the monotonic window deadline under continuous input. Before the deadline an empty socket parks the reader; only the final drain to `EAGAIN` closes an exact window. Overruns and cap drops in any batch carry through to the close. If the final drain does not reach `EAGAIN` within one second, trustworthy distinct evidence is a lower bound for this window only. The reader discards the remaining backlog until `EAGAIN`; a partial window while discarding or reconnecting never becomes an exact quiet window. A late wake closes one window rather than inventing windows it did not observe. New flows and packets use independent nftables counter samples, each timed when its own set read completes.

Rejected:

| Option | Why not |
|---|---|
| nftables dynamic sets with a timeout (`add @recent { ip saddr . ip daddr timeout 60s }`) | nftables cannot say how many elements a set holds: the daemon would list the set, a cost that grows with its size, which peaks during a scan. A full set also stops the rule that adds to it |
| an nft counter on `ct state new` alone | it counts every packet of a flow not yet answered (each retransmitted SYN), not flows; `ct mark 0` makes it one per flow |
| attribution by the event's source address | an event read after the address passed to another machine would be charged to that machine |
| placing events by the kernel's event timestamp | `CTA_TIMESTAMP_EVENT` is on `NEW` events only in recent kernels; draining at each boundary needs no timestamp |
| OR-ing a constant onto a map lookup | needs a newer nft and kernel than the hosts' floor; the map holds the marked value instead |
| `conntrack -E` as a child process | a process to supervise and a text format to parse, for the same events |
| NFLOG on new flows | a copy of each first packet to user space, for what conntrack already gives decoded |
| eBPF | a new toolchain and a kernel-version dependency for four numbers |

### Windows and evidence

A detector task, separate from the 15-second tick so a window is short, closes a window every `window_sec` of monotonic time: it drains the socket, reads `egress_new_flows` and `egress_packets` (one `nft -j list set` each), and divides each counter's change by the time actually elapsed since its last read. A boundary the task missed (it ran late) makes one longer window, never several nominal ones.

For each machine and measure, a window gives one of three readings:

| Reading | When | Toward raising | Toward clearing |
|---|---|---|---|
| exact | counters: a baseline at the window's start. Distinct sets: the socket joined for the whole window, drained at both ends, no overrun | over: counts | under: counts |
| lower bound | distinct sets only: the kernel reported an overrun (`ENOBUFS`), the drain did not empty the socket within a second (that window only), or a new distinct entry was dropped at the machine's or the host's cap. Events were lost, never added | over: counts | under: breaks the run |
| none | a counter with no baseline (a tag drawn mid-window, a daemon start); distinct sets while the socket was down for part of the window, or while a backlog is discarded | breaks the run | breaks the run |

"In a row" means consecutive windows: a reading of none breaks both runs, so two spikes with a gap between them are not two windows in a row. A socket that fails is rejoined with a backoff; its distinct windows read none until it is back. Health is its own series, never read from silence: `briqyard_egress_detector_up` (1 while the socket is joined), `briqyard_egress_detector_overruns_total`, `briqyard_egress_detector_windows_total{reading}`, `briqyard_egress_detector_tracked`.

### Signals and thresholds

A signal is raised when a measure counts toward raising for `sustain` windows in a row, and cleared when it counts toward clearing for `sustain` windows in a row, or when the machine stops.

```yaml
egress_signals:
  window_sec: 10            # 5 to 60
  sustain: 2                # windows in a row, to raise and to clear
  new_flows_per_sec: 1000   # per second over the window; 0: this signal is off
  packets_per_sec: 100000   # packets out, per second over the window
  distinct_addresses: 1000  # in one window, strictly below the achievable count
  distinct_ports: 1000      # in one window, strictly below the achievable count
  sample: 0                 # destinations kept with a raise, 0 to 32
```

These defaults are a starting profile for observation, not a measured line between misuse and legitimate use: a relay can pass the packet rate, a crawler, a test fleet or a gateway carrying many consumers the flow or distinct rates. An operator calibrates each threshold on observed distributions before anything acts on a signal. With exact windows, traffic that goes over and stays there is raised within `window_sec × (sustain + 1)` plus the last drain: 30 seconds and a fraction with these values, counting a partial first window, before the host's own scheduling.

### The signal, read

Two reasons join ADR 0019's closed list:

| Reason | Type | When | `data` |
|---|---|---|---|
| `egress_signal` | warning | a measure counted toward raising for `sustain` windows | `signal` (`new_flows`, `packets`, `distinct_addresses`, `distinct_ports`), `value`, `threshold`, `window_sec`, `reading` (`exact`, `lower_bound`), `sample` |
| `egress_signal_cleared` | normal | counted toward clearing for `sustain` windows, or the machine stopped | `signal`, `raised_seq` |

One event per raise, not per window. Neither moves the machine's version: a signal is not a change, as `session_opened` is not. `sample` holds up to `sample` destinations of the raising window, `<address>:<port>/<protocol>`, the first seen; off by default, since a destination can say who a tenant talks to; never a metric label. A sample lives as long as its event (ADR 0019: 7 days, the newest file kept) and in the raised state while the signal is raised. Nothing inside a flow is read. `briqyard_machine_egress_signal{signal}` is 1 while a signal is raised: up to four series per machine.

**The event log gets an identity.** `log_id`, random, made when the host's event log is made and kept beside it, is in every events answer (`x-briqyard-log`, and per host on fleet-wide reads). ADR 0019's seq never goes back within one `log_id`; a reader that sees another `log_id` knows its cursor means nothing there, even if the new log has already passed its seq. A raise is named by `(log_id, seq of its egress_signal event)`.

**Raised signals are also a state, read at one cut.** `GET /v1/egress-signals` answers `{ log_id, seq, raised }` under the event log's lock. Each signal includes its machine, namespace, name, and the original event's `raised_seq`, `raised_at` and `data`. State changes only after its line commits, and the top-level `seq` is the last committed line. If writing a stop's clear fails, the detector retries it at later windows. Every raise at or before `seq` is in `raised` if it is still raised and cleared otherwise; every later change is an event after `seq`. A reader that starts, comes back after a gap, or finds its cursor gone (410, or another `log_id`) reads this, then the events after its `seq`.

**Through the fleet, by reason and by host.** `GET /v1/events` gains `reason=` (a comma-separated list) on the daemon and the fleet. The fleet gains `host=` on `/v1/events` and `/v1/egress-signals`: that host's answer, as a read with `machine` has. A reader following every host reads each on its own cursor, so a host that does not answer delays only its own signals; the fleet-wide read stays whole or nothing (ADR 0006).

**Unresolved recovery is not a quiet host.** The detector starts only after host recovery succeeds. In diagnostic mode both the snapshot and events return 503 `capacity`; neither supplies a cut. Detector-up and completed windows are zero, and per-machine flow measurements are absent. On a recovered host with an uncommitted start marker, only the snapshot returns 503 `egress_snapshot_unavailable`; events remain readable.

**Quota writes become conditional.** A reader that acts on a signal may hold a tenant with its quota (ADR 0025), and needs to know that an older write of its own cannot land after a newer one. A tenant's quota gets a `version`, answered by `GET /v1/tenants/{id}/quota` and moved by every write. `PUT /v1/tenants/{id}/quota/at/{version}` is the conditional write: checked under the lock the setter takes, a version that moved answers 409 `conflict` with the quota as it is, and a tenant that does not exist answers 404 instead of being made. A write detached from its client (`api/namespaces.rs`) is checked the same way when it runs, so a timed-out write can no longer land over a later one. The plain `PUT /v1/tenants/{id}/quota` is unconditional and can place a new tenant. The version is in the path, not a header, because a client reads a capability and then writes, and a server rolled back in between ignores a header and writes: one without the route answers an unknown route and writes nothing (the CLI reports `capability_unsupported`, with no fallback to the plain route). A daemon, and the fleet at its own ingress, serve it; the plain `PUT` reads no condition and refuses an `If-Match` (400). A revision is published in memory before its directory sync: when that sync fails, the write is 503 `quota_unsynced` and the namespace's reads, writes and 409s answer the same until a later sync works, so no reader holds a version a crash can take back. The reader and the 409 body take the same lock as the writer, which holds it from the rename through the sync and the marking, and the namespaces' directory is synced once at startup, a failure leaving every namespace 503. This fence is the exact rule: when a namespace rename could not write all its records (the destination's, the machine's and its endpoints', the source's removal), both names are held in a set that no sync clears, and every read and every quota write of either answers 503 `quota_unsynced` until the daemon restarts; the restart keeps the one name a machine names (`drop_renamed_leftovers`) and its quota as it was on disk, so no hold acknowledged before it is lost, and none is acknowledged meanwhile. A name in the fence is neither made again nor deleted (503 `quota_unsynced`): only a restart clears it.

The event log's cursor keeps one rule: a line the log could not write is announced to no one, its `seq` is spent all the same (so a version that moves with a state never goes back, and an `If-Match` on the old one is 409), and no cursor handed to a reader goes past the last line on disk: a short or empty page answers the last line written, not the last line seen. That last line written advances only when a line is committed, whatever happens to machine versions: a folded flip takes a seq and no line. A `seq` never goes back within one `log_id`.

The detector acts on nothing: no stop, no drop, no limit. ADR 0018's limits stay the way to cap a machine.

## Consequences

- One more netlink socket, one more task, one map and two counter sets per host. Their cost per new flow and the host cap are measured on the dev VMs and the native qualification before the defaults are kept; this ADR states no figure until then.
- Per machine, four more base series and up to four signal series: ADR 0021's 12 become 16 to 20.
- Raised signals live in the daemon's memory. The committed `host_started` event clears all earlier raises. On restart, snapshots answer 503 and new raises wait until that marker commits. A failed marker is retried at the next window without changing the log identity. A signal still true is raised again once windows give evidence. A socket failure reads none until the socket is back, which neither raises nor clears.
- A machine sending through its tenant's gateway is measured as the gateway.
- IPv4 only, as the policy is (ADR 0012).
- Verified natively before release: a tag retired by a stop and a new machine started while the reader is held behind (no event of the old tag charged to the new machine), a drain that times out with no overrun and no traffic after it (no second window raised), a conditional quota write that lost its client and lands after a later one (refused), a conditional write to a deleted tenant (404, nothing made), a direct machine, a daemon hand-over with two machines sending and a new tag drawn after it (no flow charged to the wrong machine, no tag given twice), a reader held behind with and without an overrun, a long-lived connection (its later packets counted), a machine behind its tenant's gateway, a flow refused by policy or a limit (not counted), a flow to the host's own services or a private network (not counted), an address reused by a new machine while the reader is held behind (no count and no sample of the old machine reaches the new one), an overrun (a lower bound, the health series move), the snapshot and the events after it across a raise and a clear.
- Not built: thresholds per machine or per tenant, and any action on a signal.
