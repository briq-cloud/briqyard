# ADR 0176: A disk fork of a policy-bound machine, behind its own gateway with the same rules

Date: 2026-12-16 · Status: proposed · Amends: [ADR 0143](0143-gateway-loaded-policy-readback.md) ("Cold-born only") · Builds on: [ADR 0097](0097-a-fork-keeps-its-sources-command.md), [ADR 0016](0016-tenant-gateway.md), [ADR 0048](0048-create-answers-at-record.md), [ADR 0056](0056-move-a-machine-between-namespaces.md)

## Context

ADR 0143 binds a machine to its namespace gateway's loaded policy only when the machine is
created fresh. A fork of a bound machine is refused (`check_policy_source`), and so is any
derived request that carries a binding (`check_cold_born_request`). A caller that wants a copy
of a restricted machine's disks, still restricted, has no way to ask for one.

The binding is `{policy_format, policy_digest, enforcement_version}`. The digest is SHA-256 of
the compact JSON `{"policy_format":1,"namespace":…,"team_id":…,"briq_id":…,"hosts":[…]}`
(the gateway's `egress.rs`, field order fixed, hosts lowercased, sorted and deduplicated). It
commits to an identity as well as to the rules, so a child behind its own gateway has a
different digest from its parent's for the same hosts. Comparing the two bindings proves
nothing, and the daemon stores only digests, never the hosts.

## Decisions

### 1. The request: a disk fork that carries an equivalence proof

`ForkSpec` gains `policy_proof`. Everything else is today's create:

```json
{"namespace": "ns-child", "name": "web", "metadata": {"briq_id": "bq_child"},
 "fork": {"machine_id": "m_parent", "copy": "disk",
          "policy_proof": {"proof_format": 1, "policy_format": 1,
                           "hosts": ["api.example.com", "b.example.org"],
                           "source": {"namespace": "ns-parent", "team_id": "team_1", "briq_id": "bq_parent"},
                           "target": {"namespace": "ns-child",  "team_id": "team_1", "briq_id": "bq_child"}}},
 "egress": {"mode": "via", "via": "gateway",
            "gateway_policy": {"policy_format": 1, "policy_digest": "sha256:cba7ac07…613d", "enforcement_version": 1}}}
```

`PolicyForkProof` is parsed strictly (unknown field refused). `proof_format` and
`policy_format` are 1; any other value is refused, never ignored. `hosts` is the policy's
canonical list exactly as the gateway digests it: each host already in `canonical_host` form,
strictly ascending, at most 100; an empty list (deny all) is valid. A list that is not already
canonical is refused, not normalised. Identities follow the gateway's rule (1–128 bytes of
`A-Z a-z 0-9 _ -`). The proof is at most 64 KiB serialised.

The daemon reconstructs both commitments with the gateway's canonical form:

- `C(source)` must equal the source record's `egress.gateway_policy`, format, digest and
  enforcement version, and `source.namespace` must be the source record's namespace.
- `C(target)` must equal the request's `egress.gateway_policy`, and `target.namespace` the
  request's namespace.
- `source.team_id == target.team_id`; `source.namespace != target.namespace`.
- `enforcement_version` is the daemon's `GATEWAY_POLICY_ENFORCEMENT` on both.

The daemon never takes a rules hash, a digest or an identity on the caller's word, and never
derives one binding from the other. The child gets the same hosts and nothing else: there is no
subset, override or merge. Golden vectors (checked in unit tests against the gateway's
algorithm): the target above gives
`sha256:cba7ac078c8e389c4dbbd42c6affef6f49b65ecc623db63e33c1bd23328c613d`; the source gives
`sha256:81a64af0702df7ada530cd26590f9a5c7d1a15e2f4fac8690ae25ea2eb6eb855`.

The runtime reads no environment variable of either machine: the proof is a field of the
request, and the caller assembles it from the policy it made the parent's gateway with.

### 2. Admission: one narrow predicate

`Record::is_cold_born()` is unchanged. A new `Record::is_policy_fork()` holds when all hold:

| Part | Requirement |
|---|---|
| Provenance | `policy_fork` present and its proof verifies against the record: `C(target)` is `egress.gateway_policy`, `C(source)` is the stored `source_policy`, `target.namespace` is the record's namespace |
| Derivation | a disk fork (`copy` empty or `disk`), no `snapshot`; no restore, seed, template birth, clone origin, warm slot, launch identity, assigned run, `volume_from`; not a gateway |
| Disk copy | `fork`, once set, names `policy_fork.source_machine` |
| Egress | `mode: via`, `via: gateway`, `siblings: false`, binding present |

Every check that asks "cold-born?" for a policy decision asks `is_cold_born() ||
is_policy_fork()` instead: `check_policy_ownership[_in]`, `check_policy_dependents`,
`unsupported_policy_records`, the create's namespace turn (`create.rs:537`), `add_machine` and
the egress PATCH guard (`update.rs`). `moves.rs` keeps `is_cold_born()`, so a move stays refused.

**The source** is an ordinary machine (`own_entry`, so never a gateway), cold-born or itself a
policy fork, with a binding, `has_disks()`, and no `volume_from`. A child is therefore a valid
source for a further generation, with a proof whose `source` is the child's own identity.
`check_policy_source` keeps refusing a bound source for every request without a proof (restore,
seed, memory fork, plain fork).

**Order and locks**, all in ADR 0143's order, nothing new under the source's lock:

1. Before any replay, lock or claim: the raw request's shape (`check_cold_born_request`
   admits a binding on a derived request only for this shape) and the daemon's flag.
2. The source looked up and the proof verified against its snapshot.
3. Namespace admission, then the target namespace's turn. Under it: `check_egress` (the
   namespace's gateway exists and carries exactly the target binding) and `add_machine`, which,
   under the machine map's lock, requires the target namespace to hold no machine but its
   gateway (a private namespace) and re-runs the ownership check. The turn is released after
   the record is inserted, as for a cold-born `via` create.
4. In `make_disks`, under the source's existing clone lock (`Entry.lock`), before
   `frozen_copy`: the source is still the proof's machine, in the proof's namespace, with the
   same binding, not `destroying`, no restore pending. Otherwise the create fails.
5. The create's start, and every later start, wake and restart, re-verifies the record's
   provenance and keeps `ensure_gateway` (fresh readback) and `gateway_still_verified` before
   reservation and publication, with the target binding required. `check_egress` checks
   configured intent; the readback checks the live process.

**Provenance before the first record.** `Record.policy_fork = {proof, source_machine,
source_policy}` is set when the record is built, so the first `creating` record written by
`add_machine` carries it. `from_source` is true from that record on, as for every fork;
`Record.fork` is filled only during the disk copy and is never what eligibility relies on.

**Refusals.** One new code, `policy_fork_mismatch` (409, `MError::PolicyFork`); the rest exist.

| Refusal | Status, code |
|---|---|
| Host flag off (§5) | 409 `capability_unsupported` |
| Proof malformed: unknown field, a format not 1, a bad identity, hosts not canonical, sorted and unique, over 100 hosts or 64 KiB | 400 `invalid` |
| Shape: `copy: config`, `snapshot`, with restore, seed, template build, clone hooks, `volume.from`, an internal or warm create; egress not `via: gateway`, `siblings`, no binding | 400 `invalid` |
| Source has no binding, or is neither cold-born nor a policy fork, or has `volume_from` | 409 `policy_fork_mismatch` |
| `C(source)` is not the source's binding, or `source.namespace` not its namespace | 409 `policy_fork_mismatch` |
| `C(target)` is not the request's binding, or `target.namespace` not the request's | 409 `policy_fork_mismatch` |
| Same namespace, different team ids, unknown enforcement version | 409 `policy_fork_mismatch` |
| No gateway in the target namespace, or its binding is not the target's | 400 `invalid` (`check_egress`, unchanged) |
| Target namespace holds another machine | 409 `conflict` |
| Source changed under the clone lock (step 4) | the create fails: `error`, `create_failed` |
| A bound source without a proof | 400 `invalid` (unchanged) |
| Gateway not proved at start | 409 `gateway_policy_unverified` (unchanged) |

### 3. Recovery, hand-over, restart and the parent

- **Incomplete create.** A `creating` policy fork is failed like every derived create
  (`from_source`, ADR 0048): never resumed as a fresh create, before or after the clone. It
  ends in `error` (`create_failed`) for the caller to destroy by id; its source is left alone.
  A `creating` policy fork without `from_source` is invalid and withheld.
- **Withheld.** A record with `policy_fork` whose proof no longer verifies or whose shape fails
  the predicate is in `unsupported_policy_records`: kept with its backing, never adopted,
  published, pinned or cleared, and the daemon serves its diagnostic refusal (ADR 0143).
- **Adopted.** A running child is pinned like a cold-born bound machine; its gateway is gated
  until the readback of the gateway's current incarnation (`adopted_bound_gateways`). A hand-over
  is a recovery: the successor runs the same rules, with no separate protocol.
- **Parent deletion.** Eligibility reads only the child's own record (`source_policy` is
  stored). Deleting the parent, its gateway or its namespace leaves a completed child valid; the
  disks follow the ordinary fork's clone rules.
- **Fixed for life.** The binding cannot change (ADR 0143), the child cannot move, and a rename
  of a namespace that holds a policy fork is refused (the proof names the namespace). The
  target gateway cannot be replaced or deleted while the child exists (unchanged).

### 4. The fleet: the gateway and the child on the source's host, no spill

`PUT /v1/namespaces/{id}/gateway?source_machine=<id>` places a new namespace on the host the
fleet's index gives for that machine, and only there:

| Condition | Refusal |
|---|---|
| The fleet's `placement.policy_forks` is off | 409 `capability_unsupported` |
| The spec has no `policy`, or `placement_request_id` is also given | 400 `invalid` |
| The machine is not in the index | 404 `not_found` (never placed elsewhere) |
| A `region` is given and is not the host's | 400 `invalid` |
| The namespace is pinned to another host | 409 `other_host` |
| The host is withdrawn, draining, retiring, upgrading or down | 409 `host_unavailable` |
| The host does not say `policy_fork_v1: true`, asked now | 409 `capability_unsupported` |
| The namespace is vacated from that host (ADR 0173) | as `refuse_vacated` |
| No room on that host | `no_room`, as today; no other host is tried |

A create whose `fork.policy_proof` is set is forwarded only to the source's host: the source must
be in the index (else 404 `not_found`, never `reg.place`), the namespace already pinned to that
host by the gateway `PUT` (else 409 `other_host`), and the host must say `policy_fork_v1`, asked
now. Neither request is a plain first create (ADR 0173: not vacatable).

**Clean-up is by identity.** The fleet releases its hold on any failure. A caller resolves a
failed or unanswered attempt by its namespace id (`GET /v1/namespaces/{id}`, then the
gateway's and the namespace's `DELETE`) and by the child's name and id (`NameTaken` replays
the machine, ADR 0048), never by a pattern.

### 5. Capability, default off

- Daemon: config `network.policy_forks` (default false). On, `GET /v1/status` says
  `policy_fork_v1: true` and new policy forks are admitted. Off, a new one is refused with 409
  `capability_unsupported`; existing children keep every lifecycle path (eligibility never
  reads the flag), so turning it off strands nothing.
- Fleet: config `placement.policy_forks` (default false); its status says `policy_fork_v1`
  only when on, and it asks the host's own status before each forward, as for
  `gateway_policy_v1`. No registry or heartbeat field.
- A caller requires the fleet's `policy_fork_v1` before sending `source_machine` or a proof.

### 6. Still refused

A memory fork (`snapshot`), a `copy: config` fork, a seed, a restore, a template build, a warm
slot or assignment, a lineage volume, a move, a namespace rename, an egress PATCH or any
rebinding, a fork into the source's own namespace or a shared one, `siblings`, and any subset,
override or merge of the rules.

### 7. What the caller owns

The child's disk is the parent's at the copy: files it wrote stay, including any CA, proxy
setting or trust bundle. None of them routes: routing is the host's (`via: gateway`, nft, the
gate), so a file in the guest grants nothing. The caller rewrites what it manages (boot files,
trust, proxy configuration) before the workload runs. A fork that copies no disk is a fresh
create and is reported as such, never as a copy.

## Rollback and mixed versions

- An older daemon ignores `policy_proof` and refuses the request (`check_policy_source`). An
  older fleet ignores `source_machine`: the caller never sends it without the fleet's flag.
- A completed child has `from_source`/`fork`, so an older daemon sees a derived machine with a
  binding and withholds it, entering its diagnostic refusal for the whole host. **A host that
  holds a policy fork is not rolled back below this release.** `policy_fork` is kept in the
  record's unknown fields (ADR 0027).
- The release ships with both flags off; an older binary refuses a config that names
  `policy_forks`, so the flag is removed before such a rollback.

## Tests

- **Unit (daemon):** proof parsing and every refusal of the table; the golden vectors; a
  source binding or target binding off by one byte; deny-all; a second generation; the
  predicate over every derivation field; flag off for new forks and on for existing children;
  the clone-lock recheck (source changed, destroying); provenance in the first `creating`
  record; recovery of a create interrupted before and after the clone (failed, not resumed); a
  tampered `policy_fork` withheld; an adopted child pinned with its gateway gated; a failed
  readback at start and at adoption; parent deleted then child restarted; move, rename and egress
  PATCH refused; a record with `policy_fork` read as an older daemon reads it (unknown field,
  derived) is withheld.
- **Unit (fleet):** each row of §4's table; the source's host chosen when another has more room;
  `no_room` without spill; status advertises the flag only when configured.
- **Unit (CLI):** `machine fork --policy-proof <file>` and `gateway put --source-machine`,
  refused when the server lacks `policy_fork_v1`; the `policy fork` line of `machine get`.
- **Native:** `hack/e2e.sh` (a policy fork admitted behind its own gateway, a bad proof refused,
  a daemon restart, the parent deleted); `hack/fleet-two-hosts.sh` (gateway and child on the
  source's host, no spill when it is full); `hack/gateway-policy-qual.py` under
  `hack/qualify.sh` (the child reaches only its gateway, the gate is closed after a crash
  between create and clone, and through a hand-over until the readback). Counts go to
  `docs/DEVELOPMENT.md`.

## Not claimed

The daemon proves that the child's gateway was born with the same hosts as the parent's and that
its running process loaded them (ADR 0143). It does not prove what the copied disk contains,
and the nft rules need native packet qualification before any host turns the flag on.
