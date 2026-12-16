# ADR 0176: A disk fork of a policy-bound machine, behind its own gateway with the same rules

Date: 2026-12-16 · Status: accepted · Amends: [ADR 0143](0143-gateway-loaded-policy-readback.md) ("Cold-born only") · Builds on: [ADR 0097](0097-a-fork-keeps-its-sources-command.md), [ADR 0016](0016-tenant-gateway.md), [ADR 0048](0048-create-answers-at-record.md), [ADR 0056](0056-move-a-machine-between-namespaces.md)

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
- `source.team_id == target.team_id`; `source.namespace != target.namespace`;
  `source.briq_id != target.briq_id`.
- `enforcement_version` is the daemon's `GATEWAY_POLICY_ENFORCEMENT` on both.

The digest proves identities and rules, not authorization. The API above the daemon verifies
that the caller owns the source and the target before it sends the request.

The daemon never takes a rules hash, a digest or an identity on the caller's word, and never
derives one binding from the other. The child gets the same hosts and nothing else: there is no
subset, override or merge. Golden vectors (checked in unit tests against the gateway's
algorithm, and against the gateway's own `EgressPolicy::parse`): the target above gives
`sha256:cba7ac078c8e389c4dbbd42c6affef6f49b65ecc623db63e33c1bd23328c613d`; the source gives
`sha256:81a64af0702df7ada530cd26590f9a5c7d1a15e2f4fac8690ae25ea2eb6eb855`; the target with no
hosts (deny all) gives
`sha256:9a8bab45c5f72e8cd8cf955080dfc6793803f61a6c36905221a53ff7eecec051`.

The runtime reads no environment variable of either machine: the proof is a field of the
request, and the caller assembles it from the policy it made the parent's gateway with.

### 2. Admission: one narrow predicate

`Record::is_cold_born()` is unchanged. `Record::policy_admissible()` answers whether a loaded
policy may serve a record: a record with the policy-fork marker (`policy_fork`) by the fork rule
alone, whatever else it says, even without a binding; any other by the cold-born rule. The fork
rule:

| Part | Requirement |
|---|---|
| Provenance | its proof verifies against the record: `C(target)` is `egress.gateway_policy`, `C(source)` is the stored `source_policy`, `target.namespace` is the record's namespace, the identities' rules of §1 |
| Derivation | `from_source`; no template birth, clone origin, warm slot, launch identity, assigned run, `volume_from`; not a gateway |
| Disk copy | `fork` names `policy_fork.source_machine`; a record with disks (`has_disks()`) has it |
| Egress | `mode: via`, `via: gateway`, `siblings: false` |

Every check that asked "cold-born?" for a policy decision asks `policy_admissible()`:
`check_policy_ownership[_in]`, `check_policy_dependents`, `unsupported_policy_records` (which
also lists any marked record that fails the rule), the create's namespace turn, `add_machine`
and the PATCH guards (`update.rs`). `moves.rs` and the assigned-run paths keep
`is_cold_born()`, so a move stays refused.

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
   under the machine map's lock, re-runs the ownership check, resolves the name (below), then
   requires the target namespace to hold no machine but its gateway, retained assignment
   targets included. The turn is released after the record is inserted, as for a cold-born
   `via` create.
4. In `make_disks`, under the source's existing clone lock (`Entry.lock`), before
   `frozen_copy`: the source is still the proof's machine, in the proof's namespace, with the
   same binding, not `destroying`, no restore pending. Otherwise the create fails.
5. The create's start, and every later start, wake and restart, re-verifies the record's
   provenance and keeps `ensure_gateway` (fresh readback) and `gateway_still_verified` before
   reservation and publication, with the target binding required. `check_egress` checks
   configured intent; the readback checks the live process.

**A private namespace, both ways.** While a policy fork's record exists, no create, move-in,
assignment staging or assignment commit adds a machine to its namespace: each checks, under the
machine map's lock, live records and retained assignment targets (`check_fork_namespace`). Only
the namespace's gateway may be there besides it.

**An exact retry.** A name already taken in the target namespace answers `NameTaken` with that
machine only when it is the same policy fork: the same proof, the same source machine, the same
egress, and a record that passes the fork rule. Any other machine of that name is 409
`conflict`, so a caller never adopts a machine on its name alone. This is resolved before the
occupancy check.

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
| `C(target)` is not the request's binding | 409 `policy_fork_mismatch` |
| Same namespace, different team ids, the same briq id, unknown enforcement version | 409 `policy_fork_mismatch` |
| No gateway in the target namespace, or its binding is not the target's (a `target.namespace` that is not the request's lands here: the binding commits to the namespace) | 400 `invalid` (`check_egress`, unchanged) |
| Target namespace holds another machine; a machine of that name that is not this policy fork | 409 `conflict` |
| Source changed under the clone lock (step 4) | the create fails: `error`, `create_failed` |
| A bound source without a proof | 400 `invalid` (unchanged) |
| Gateway not proved at start | 409 `gateway_policy_unverified` (unchanged) |

### 3. Recovery, hand-over, restart and the parent

- **Incomplete create.** A `creating` policy fork is failed like every derived create
  (`from_source`, ADR 0048): never resumed as a fresh create, before or after the clone. It
  ends in `error` (`create_failed`) for the caller to destroy by id; its source is left alone.
  A marked record is never taken up from its image: `recover_create` asks for the marker as
  well as `from_source`. A marked record without `from_source` is invalid and withheld.
- **Teardown only.** A destroy writes `destroying` before its cleanup, and `has_disks()` is true
  from then on. A policy fork whose create failed before its copy (no `fork`) and whose destroy
  was then cut short would fail the disk-copy rule and fault the whole host at the next start.
  Such a record, `destroying` with no `fork` and the rest of the predicate holding
  (`policy_fork_teardown()`), is left out of `unsupported_policy_records`; the tick finishes its
  destroy. It stays inadmissible: `destroying` never starts, forks or serves, and nothing reads
  it as admissible. Any other shape in `destroying` is withheld as before.
- **Withheld.** A record with `policy_fork` whose proof no longer verifies or whose shape fails
  the predicate is in `unsupported_policy_records`: kept with its backing, never adopted,
  published, pinned or cleared, and the daemon serves its diagnostic refusal (ADR 0143).
- **Adopted.** A running child is pinned like a cold-born bound machine; its gateway is gated
  until the readback of the gateway's current incarnation (`adopted_bound_gateways`). A hand-over
  is a recovery: the successor runs the same rules, with no separate protocol.
- **Parent deletion.** Eligibility reads only the child's own record (`source_policy` is
  stored). Deleting the parent, its gateway or its namespace leaves a completed child valid; the
  disks follow the ordinary fork's clone rules.
- **Fixed for life.** The binding cannot change (ADR 0143); the child cannot move, which also
  refuses the rename of its namespace a move would do. The target gateway cannot be replaced or
  deleted while the child exists (unchanged).
- **Egress PATCH: existing behaviour kept.** A PATCH whose egress equals the stored one passes,
  as for a cold-born bound machine; a PATCH that adds, removes or changes the binding is refused.
  With a binding, `Egress::check` already requires `via: gateway` and no siblings, so an equal
  binding is the same egress: refusing it would add nothing to safety.

### 4. The fleet: the gateway and the child on the source's host, no spill

`PUT /v1/namespaces/{id}/gateway?source_machine=<id>` places a new namespace on the host the
fleet's index gives for that machine, and only there:

| Condition | Refusal |
|---|---|
| The fleet's `placement.policy_forks` is off | 409 `capability_unsupported` |
| The spec has no `policy`, or `placement_request_id` is also given | 400 `invalid` |
| `source_machine` on any other namespace `PUT` (quota, quota at a version) | 400 `invalid`, before placement or hold, whatever the flag |
| The machine is not in the index | 404 `not_found` (never placed elsewhere) |
| A `region` is given and is not the host's | 400 `invalid` |
| The namespace is pinned to another host | 409 `other_host` |
| The host is withdrawn, draining, retiring, upgrading or down, the namespace already pinned there included; checked before the capability is asked | 409 `host_unavailable` |
| The host does not say `policy_fork_v1: true`, asked now | 409 `capability_unsupported` |
| The namespace is vacated from that host (ADR 0173) | as `refuse_vacated` |
| No room on that host, or it takes no new namespace for its fill or a condition | 503 `capacity`, as every capacity refusal; no other host is tried |

A create whose `fork.policy_proof` is set is forwarded only to the source's host: the source must
be in the index (else 404 `not_found`, never `reg.place`), the namespace already pinned to that
host by the gateway `PUT` (else 409 `other_host`), and the host must say `policy_fork_v1`, asked
now. Neither request is a plain first create (ADR 0173: not vacatable).

**Clean-up is by identity.** The fleet releases its hold on any failure. A caller resolves a
failed or unanswered attempt by its namespace id (`GET /v1/namespaces/{id}`, then the
gateway's and the namespace's `DELETE`) and by the child's name and id (`NameTaken` replays
the same policy fork only), never by a pattern. It never cleans up a namespace it did not create
for this fork, or one whose contents it cannot identify: that stays for an operator.

**The answer** is the namespace, as for any gateway `PUT`, with `host` set to the host it was
placed on, and the `x-briqyard-host` header: the caller asserts it is the source's host.

### 5. Capability, default off

- Daemon: config `network.policy_forks` (default false). On, `GET /v1/status` says
  `policy_fork_v1: true` and new policy forks are admitted. Off, a new one is refused with 409
  `capability_unsupported`; existing children keep every lifecycle path (eligibility never
  reads the flag), so turning it off strands nothing.
- Fleet: config `placement.policy_forks` (default false); its status says `policy_fork_v1`
  only when on, and it asks the host's own status before each forward, as for
  `gateway_policy_v1`. No registry or heartbeat field.
- Both are in `GET /v1/status`, as `gateway_policy_v1` is, on the daemon and on the fleet. A
  caller requires `gateway_policy_v1` and `policy_fork_v1` there before sending
  `source_machine` or a proof.

### 6. Still refused

A memory fork (`snapshot`), a `copy: config` fork, a seed, a restore, a template build, a warm
slot or assignment, a lineage volume, a move, a namespace rename, any rebinding (an egress PATCH
that changes the binding), a fork into the source's own namespace or a shared one, a peer joining
a fork's namespace, `siblings`, and any subset, override or merge of the rules.

### 7. What the child is made of

- **Disks.** Both: the root disk always, the data volume when the source has one (`make_disks`
  copies `root`, and `data` only when the record has a volume). A volume-less source's fork
  still copies its root disk.
- **Boot files.** The request's `files` only (ADR 0097: a disk fork inherits none). Every boot
  writes the record's boot files before the workload starts, the first included, so the fork's
  own CA and configuration are in place before user code.
- **Env.** `inherit_run_config`: the source's variables, under the request's, the request
  winning per key. An empty value does not remove a source variable; a caller that must replace
  a key sends it.
- **Provenance in every answer.** The create's answer, `GET /v1/machines/{id}` and a
  `NameTaken` body carry `policy_fork: {source_machine, source_namespace, source_policy}` from
  the first record on; `fork` (the copy's origin) appears once the copy is made. The caller
  verifies a child, or adopts it after `NameTaken`, by its own proof: `C(source)` is
  `policy_fork.source_policy`, `C(target)` is `egress.gateway_policy`, and the namespace and
  `source_machine` are its own. The daemon answers `NameTaken` only for the same fork.

### 8. What the caller owns

The child's disk is the parent's at the copy: files it wrote stay, including any CA, proxy
setting or trust bundle. None of them routes: routing is the host's (`via: gateway`, nft, the
gate), so a file in the guest grants nothing. The caller rewrites what it manages (boot files,
trust, proxy configuration) before the workload runs. A fork that copies no disk is a fresh
create and is reported as such, never as a copy.

## Rollback and mixed versions

- An older daemon ignores `policy_proof` and refuses the request (`check_policy_source`). An
  older fleet ignores `source_machine`: the caller never sends it without the fleet's flag.
- A completed child has `from_source`/`fork`, so an older daemon sees a derived machine with a
  binding and withholds it, entering its diagnostic refusal for the whole host. That is a
  last-resort safety behaviour, not a path: nothing is retrofitted into older releases.
  `policy_fork` is kept in the record's unknown fields (ADR 0027).
- **The hand-over guard.** While any stored machine record carries `policy_fork` (creating,
  stopped, failed or withheld), the daemon's hand-over admission asks the replacement
  `briqyardd policy-fork-capabilities` and requires `policy-fork-v1`; an older binary does not
  answer it and the hand-over is refused (`handover refused; daemon remains serving`). An
  inventory that cannot be read (a record that is not JSON, an unreadable directory) refuses
  as well, whichever order the directory lists it in: every record is read. A stop, a binary swap and a start outside the hand-over bypass this guard; the
  runbook forbids it on such a host.
- **The way out** is to turn `network.policy_forks` off (no new admissions) and roll forward.
  Removing the config keys is not clearance: existing records keep the guard until the
  children are destroyed. The release ships with both flags off, so a rollback before any
  child exists meets nothing.

## Tests

- **Unit (daemon, `machine/tests/gateway_policy/forks.rs`):** the golden vectors and deny-all;
  admission with provenance in the first `creating` record, the copy's `fork` origin and the
  start's readback of the target gateway; every refusal of §2 before any record; the flag off
  for new forks; the private namespace both ways (create, move-in) and the exact retry against
  a different fork of that name; the clone-lock recheck; a parent deleted, the child kept and
  started, an equal egress PATCH passing and a rebinding and a move refused; malformed marked
  records (no `from_source`, copied without `fork`, `fork` of another machine, no binding,
  another namespace, a tampered source binding) withheld; an interrupted marked create failed,
  never taken up from its image, with or without `from_source`; startup after a hand-over
  withholding a marked record without `from_source`; a create failed before its copy, its
  destroy cut short, then a restart: no host fault, the destroy finished, other machines served,
  and the same shape without `from_source` still withheld; the hand-over guard (an older
  replacement refused while a record exists, failed records included, an unreadable inventory
  refused) and the scan, which finds an unreadable record before or after a marked one.
- **Unit (fleet, `tests/policy_forks.rs`):** gateway and child on the source's host when another
  has more room; an unknown source, a spec without policy, a placement admission, a fork before
  its gateway, a namespace pinned elsewhere, no room (no spill) and a host without the
  capability refused; both refused and the status flag false with the fleet's flag off;
  `source_machine` on both quota routes refused with the flag on and off, nothing pinned; a
  namespace pinned to a draining source host refused; a source host marked down refused as
  `host_unavailable` before its capability is asked.
- **Native** (the flags on in `hack/native-ci.sh`, `hack/native-ci-two-hosts.sh` and the dev
  configs): `hack/qualify.sh`, in the gateway-policy section, forks the bound consumer with the
  real credential gateway: the child bound to the target's digest with its source named, its
  own gateway read back with that digest, the listed host reached and an unlisted one refused
  (CONNECT 403) from the child, a direct connection from the child denied while the open
  machine's same connection gets through; the same after the parent's destroy and after a
  daemon kill, counted only once the kill is confirmed (the kill landed and another daemon
  process, by pid and start time, answers). 7 checks. `hack/fleet-two-hosts.sh`: the source's host draining refuses the gateway and
  nothing is placed on the other host (2 checks). Both must pass before any host turns the flag
  on.

## Not claimed

The daemon proves that the child's gateway was born with the same hosts as the parent's and that
its running process loaded them (ADR 0143). It does not prove what the copied disk contains,
and the nft rules need native packet qualification before any host turns the flag on.
