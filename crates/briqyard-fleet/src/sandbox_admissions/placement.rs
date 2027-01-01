//! Placement admission (ADR 0128): where a namespace's first dispatches go, across an ordered
//! list of regions. One decision, made under the registry lock before any host is asked, saved
//! before it is answered, and held to by the gateway `PUT` and the create that carry its id.
use super::*;
use crate::registry::{choose, Choice, Ranked};
use chrono::{DateTime, Duration, Utc};

/// Seeds a consumer may offer: each is checked on its host before the walk.
const MAX_SEEDS: usize = 8;
const PROFILES: [&str; 3] = ["init-ready-v1", "sandbox-ready-v1", "service-ready-v1"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    Gateway,
    Consumer,
}
impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Gateway => "gateway",
            Role::Consumer => "consumer",
        }
    }
}

/// What one of the namespace's first dispatches will ask for, with the fields its create or
/// `PUT` carries.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VolumeSource {
    lineage: String,
    host: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct VolumeDecision {
    hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Requirement {
    role: Role,
    size: api::Size,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume_gb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume_from: Option<VolumeSource>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    runtime_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_profile: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    egress_siblings: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_seeds: Vec<Selector>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    regions: Vec<String>,
    requirements: Vec<Requirement>,
    /// The caller accepts a namespace in a later region of `regions` when the first is queueing
    /// boots (ADR 0130). Left out of the body, so of its fingerprint, unless set: a retry from a
    /// client that never sends it matches its stored admission.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    spill_when_busy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Binding {
    New,
    Existing,
}

/// What a region came to in the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Class {
    Placed,
    Unconfirmed,
    Ineligible,
    /// Passed over for its queue of boots (ADR 0130); `Outcome::depth` says how deep.
    Busy,
    /// Also what a name this release does not know reads as, so a record written by a later
    /// release that rolled back to this one stays readable.
    #[serde(other)]
    Full,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Outcome {
    region: String,
    outcome: Class,
    /// With `Busy`: the waves of queued boots seen in the region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    depth: Option<u32>,
}

/// The answer, stored and replayed as it was.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Decision {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume: Option<VolumeDecision>,
    region: String,
    host: String,
    binding: Binding,
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<Selector>,
    regions: Vec<Outcome>,
}

/// A placement admission's body, its decision and the roles dispatched under it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Record {
    request: Request,
    decision: Decision,
    #[serde(default)]
    dispatched: Vec<Role>,
}
impl Record {
    /// Whether every requirement has been dispatched.
    pub(super) fn complete(&self) -> bool {
        self.request
            .requirements
            .iter()
            .all(|r| self.dispatched.contains(&r.role))
    }
    fn requirement(&self, role: Role) -> Option<&Requirement> {
        self.request.requirements.iter().find(|r| r.role == role)
    }
}

fn invalid(message: &str) -> Refusal {
    err(StatusCode::BAD_REQUEST, "invalid", message)
}

fn validate(request: &Request) -> Result<(), Refusal> {
    let regions = &request.regions;
    if regions.is_empty()
        || regions.len() > 16
        || regions.iter().any(|r| r.is_empty() || r.len() > 64)
    {
        return Err(invalid("regions: want 1 to 16 names"));
    }
    if regions
        .iter()
        .enumerate()
        .any(|(i, r)| regions[..i].contains(r))
    {
        return Err(invalid("regions: a region is listed once"));
    }
    let reqs = &request.requirements;
    if reqs.is_empty() || reqs.len() > 2 || (reqs.len() == 2 && reqs[0].role == reqs[1].role) {
        return Err(invalid(
            "requirements: want one gateway, one consumer, or both",
        ));
    }
    for r in reqs {
        r.size
            .check()
            .map_err(|why| err(StatusCode::BAD_REQUEST, "invalid", why))?;
        if r.memory_profile
            .as_deref()
            .is_some_and(|p| !PROFILES.contains(&p))
        {
            return Err(invalid("requested template profile is unsupported"));
        }
        match r.role {
            Role::Gateway => {
                if r.volume_from.is_some() {
                    return Err(invalid(
                        "a gateway requirement cannot name a volume lineage",
                    ));
                }
                if api::class_name(&r.runtime_class) != api::DEFAULT_CLASS
                    || r.memory_profile.is_some()
                    || r.egress_siblings
                    || !r.sandbox_seeds.is_empty()
                {
                    return Err(invalid("a gateway requirement takes a size and a volume"));
                }
            }
            Role::Consumer => {
                if r.volume_from
                    .as_ref()
                    .is_some_and(|from| !api::valid_id(&from.lineage) || from.host.is_empty())
                {
                    return Err(invalid("invalid volume lineage source"));
                }
                if r.sandbox_seeds.len() > MAX_SEEDS
                    || r.sandbox_seeds.iter().any(|s| {
                        !api::valid_id(&s.machine_id)
                            || !api::valid_id(&s.snapshot)
                            || !api::valid_id(&s.generation)
                    })
                {
                    return Err(invalid("invalid sandbox selector"));
                }
            }
        }
    }
    Ok(())
}

/// The policy a requirement asks of a host, as its create or `PUT` would.
fn requirement_policy(base: &Policy, r: &Requirement) -> Policy {
    Policy {
        require_egress_siblings: r.egress_siblings,
        require_named_memory: r.memory_profile.is_some(),
        require_volume_lineage: r.volume_from.is_some(),
        named_memory_profile: r
            .memory_profile
            .clone()
            .unwrap_or_else(|| "init-ready-v1".into()),
        runtime_class: r.runtime_class.clone(),
        ..base.clone()
    }
}

/// What all the requirements ask of a host, as guest memory, CPU and disk.
struct Needs {
    memory_mb: u32,
    cpu_millis: u32,
    disk_mb: u64,
}
fn needs(reqs: &[Requirement]) -> Needs {
    Needs {
        memory_mb: reqs.iter().map(|r| r.size.memory_mb).sum(),
        cpu_millis: reqs.iter().map(|r| r.size.cpu_millis()).sum(),
        disk_mb: reqs.iter().map(|r| disk_need(r.volume_gb)).sum(),
    }
}
/// The memory the requirements reserve on `host`, with its own policy; `None`: one it cannot.
fn physical(host: &HostRec, reqs: &[Requirement]) -> Option<u32> {
    reqs.iter().try_fold(0u32, |sum, r| {
        host.reservation_mb(r.size.memory_mb)
            .map(|m| sum.saturating_add(m))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostClass {
    Candidate,
    Full,
    Unknown,
    Ignored,
}

/// How a host counts for the requirements (ADR 0128). `new_namespace` holds it to the fill
/// ceiling too, as a placement does; a namespace already there only needs room and no pressure.
fn classify(
    host: &HostRec,
    reqs: &[Requirement],
    base: &Policy,
    now: DateTime<Utc>,
    new_namespace: bool,
) -> HostClass {
    if host.withdrawn()
        || !reqs
            .iter()
            .all(|r| host.has_capabilities(&requirement_policy(base, r)))
    {
        return HostClass::Ignored;
    }
    match host.state.as_str() {
        "ready" => {
            // Tested before `full`: `pressure` includes the unresolved policy.
            if now - host.last_seen >= base.down_after || host.memory_policy_unresolved() {
                return HostClass::Unknown;
            }
            let n = needs(reqs);
            let admits = match new_namespace {
                true => host.takes_new_namespaces(base),
                false => host.pressure().is_none(),
            };
            let room =
                physical(host, reqs).is_some_and(|mb| host.has_room(mb, n.disk_mb, n.cpu_millis));
            match admits && room {
                true => HostClass::Candidate,
                false => HostClass::Full,
            }
        }
        "down" | "upgrading" => HostClass::Unknown,
        _ => HostClass::Ignored,
    }
}

fn region_class(classes: &[HostClass]) -> Class {
    let has = |c| classes.contains(&c);
    if has(HostClass::Candidate) {
        Class::Placed
    } else if has(HostClass::Unknown) {
        Class::Unconfirmed
    } else if has(HostClass::Full) {
        Class::Full
    } else {
        Class::Ineligible
    }
}

/// A seed checked on its host before the walk.
type Checked = (Selector, String);

struct Plan {
    volume: Option<VolumeDecision>,
    host: String,
    region: String,
    binding: Binding,
    mode: Mode,
    seed: Option<Selector>,
    regions: Vec<Outcome>,
    /// How a new namespace's host was ranked, logged when the decision is taken.
    ranked: Option<Ranked>,
    /// The candidate hosts of the regions found busy: read afresh before the walk is final.
    busy_hosts: Vec<HostRec>,
}

/// The 503 of a walk that placed nothing, with what each region came to.
fn refused(reason: &str, message: String, regions: &[Outcome]) -> Refusal {
    err(StatusCode::SERVICE_UNAVAILABLE, "capacity", message)
        .with_fields(serde_json::json!({"reason": reason, "regions": regions}))
}

/// Why the first region, which no host of counts, refuses: as a create in that region alone
/// would (ADR 0128).
fn refuse_first_region(
    st: &AppState,
    reg: &Registry,
    namespace: &str,
    region: &str,
    reqs: &[Requirement],
    ask: &Ask,
) -> Refusal {
    let why = (|| {
        for r in reqs {
            refuse_class(reg, None, namespace, &r.runtime_class, region)?;
        }
        if reqs.iter().any(|r| r.egress_siblings) {
            refuse_no_siblings(reg, region)?;
        }
        for profile in reqs.iter().filter_map(|r| r.memory_profile.as_deref()) {
            refuse_no_named_memory(reg, region, profile)?;
        }
        Ok(())
    })();
    match why {
        Err(refusal) => refusal,
        Ok(()) => no_room(st, reg, &Ask { region, ..*ask }),
    }
}

/// Counts a refusal in each region found full, once (ADR 0042).
fn count_full(st: &AppState, reg: &Registry, regions: &[Outcome], ask: &Ask) {
    for o in regions.iter().filter(|o| o.outcome == Class::Full) {
        let resource = reg.shortage(
            &o.region,
            ask.memory_mb,
            ask.disk_mb,
            ask.cpu_millis,
            &st.policy,
        );
        unschedulable(st, reg, &o.region, resource, ask, None);
    }
}

/// The decision for `request`, from the registry as it is: nothing is changed, so a refusal
/// leaves the registry as it was.
fn decide(
    st: &AppState,
    reg: &Registry,
    namespace: &str,
    request: &Request,
    seeds: &[Checked],
    now: DateTime<Utc>,
    will_retry: bool,
) -> Result<Plan, Refusal> {
    if crate::enrollment_dispatch::unresolved_namespace(reg, namespace, None) {
        return Err(conflict("namespace has an unresolved enrollment create"));
    }
    let reqs = &request.requirements;
    let n = needs(reqs);
    let (need_mb, n_cpu_millis) = (n.memory_mb, n.cpu_millis);
    let ask = Ask {
        namespace,
        region: &request.regions[0],
        memory_mb: n.memory_mb,
        cpu_millis: n.cpu_millis,
        disk_mb: n.disk_mb,
        what: "placement",
        will_retry,
    };
    // The seeds still where the check found them.
    let seeds: Vec<&Checked> = seeds
        .iter()
        .filter(|(s, host)| {
            reg.host_of_machine(&s.machine_id)
                .is_some_and(|h| h.id == *host)
        })
        .collect();
    let seeded = |h: &HostRec| {
        seeds.iter().any(|(_, host)| *host == h.id)
            && crate::create::require_memory_profile(h, st.policy.down_after, "sandbox-ready-v1")
                .is_ok()
    };
    let volume_from = reqs
        .iter()
        .find_map(|requirement| requirement.volume_from.clone());
    let requested_volume = volume_from.clone();
    let volume_decision = volume_from.as_ref().map(|from| {
        let Some(host) = reg
            .hosts
            .get(&from.host)
            .filter(|h| !reg.vacated_on(namespace, &h.id))
        else {
            return VolumeDecision {
                hit: false,
                reason: Some("host_unavailable".into()),
            };
        };
        if reg.peer_loss_pending(&host.id)
            || !host.volume_lineage_v1
            || !request.regions.contains(&host.region)
        {
            return VolumeDecision {
                hit: false,
                reason: Some("host_unavailable".into()),
            };
        }
        if reg
            .namespaces
            .get(namespace)
            .is_some_and(|pinned| pinned != &host.id)
        {
            return VolumeDecision {
                hit: false,
                reason: Some("namespace".into()),
            };
        }
        match classify(
            host,
            reqs,
            &st.policy,
            now,
            !reg.namespaces.contains_key(namespace),
        ) {
            HostClass::Candidate
                if st.policy.spill_waves > 0
                    && host.boot_queue.is_some()
                    && host.waves() >= st.policy.spill_waves =>
            {
                VolumeDecision {
                    hit: false,
                    reason: Some("busy".into()),
                }
            }
            HostClass::Candidate => VolumeDecision {
                hit: true,
                reason: None,
            },
            HostClass::Full => VolumeDecision {
                hit: false,
                reason: Some("capacity".into()),
            },
            _ => VolumeDecision {
                hit: false,
                reason: Some("host_unavailable".into()),
            },
        }
    });
    let direct_hit = volume_decision
        .as_ref()
        .is_some_and(|decision| decision.hit)
        .then(|| {
            volume_from
                .as_ref()
                .and_then(|from| reg.hosts.get(&from.host))
                .cloned()
        })
        .flatten();
    let volume_from = requested_volume;
    let finish = |h: &HostRec, binding, regions: Vec<Outcome>| {
        let seed = seeded(h)
            .then(|| seeds.iter().find(|(_, host)| *host == h.id))
            .flatten()
            .map(|(s, _)| s.clone());
        Plan {
            volume: volume_decision.clone().map(|mut decision| {
                if volume_from.as_ref().is_some_and(|from| from.host == h.id) {
                    decision.hit = true;
                    decision.reason = None;
                }
                decision
            }),
            host: h.id.clone(),
            region: h.region.clone(),
            binding,
            mode: if seed.is_some() {
                Mode::SandboxSeed
            } else {
                Mode::Cold
            },
            seed,
            regions,
            ranked: None,
            busy_hosts: Vec::new(),
        }
    };
    if let Some(host) = direct_hit {
        let binding = if reg.namespaces.contains_key(namespace) {
            Binding::Existing
        } else {
            Binding::New
        };
        let regions = vec![Outcome {
            region: host.region.clone(),
            outcome: Class::Placed,
            depth: None,
        }];
        return Ok(finish(&host, binding, regions));
    }
    // A namespace already pinned: its host, if the requirements fit there. A stack is never
    // split.
    if let Some(pinned) = reg.namespaces.get(namespace) {
        let host = reg.hosts.get(pinned);
        if let Some(h) = host.filter(|h| {
            !reg.peer_loss_pending(&h.id)
                && classify(h, reqs, &st.policy, now, false) == HostClass::Candidate
        }) {
            let regions = vec![Outcome {
                region: h.region.clone(),
                outcome: Class::Placed,
                depth: None,
            }];
            return Ok(finish(h, Binding::Existing, regions));
        }
        let region = host.map_or("", |h| h.region.as_str());
        let resource = reg
            .host_shortage(pinned, n.memory_mb, n.disk_mb, n.cpu_millis)
            .unwrap_or(Resource::Pressure);
        unschedulable(st, reg, region, resource, &ask, Some(pinned));
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "capacity",
            format!(
                "host {pinned}, where namespace {namespace} is, has no room for these requirements"
            ),
        ));
    }
    let all_default = reqs
        .iter()
        .all(|r| api::class_name(&r.runtime_class) == api::DEFAULT_CLASS);
    // The walk of ADR 0130 for a request that opts in, on a fleet that spills and more than one
    // region; any other is the walk of ADR 0128, to the letter.
    let spill = (request.spill_when_busy && request.regions.len() > 1)
        .then_some(st.policy.spill_waves)
        .filter(|n| *n > 0);
    // The regions with a candidate, in order: where, the host the pick chooses, and its waves.
    let mut found: Vec<(usize, &HostRec, u32, Option<Ranked>)> = Vec::new();
    let mut busy_hosts: Vec<HostRec> = Vec::new();
    let mut outcomes: Vec<Outcome> = Vec::new();
    for (i, region) in request.regions.iter().enumerate() {
        let hosts: Vec<(&HostRec, HostClass)> = reg
            .hosts
            .values()
            .filter(|h| {
                h.region == *region
                    && !reg.peer_loss_pending(&h.id)
                    && !reg.vacated_on(namespace, &h.id)
            })
            .map(|h| (h, classify(h, reqs, &st.policy, now, true)))
            .collect();
        let classes: Vec<HostClass> = hosts.iter().map(|(_, c)| *c).collect();
        let class = region_class(&classes);
        outcomes.push(Outcome {
            region: region.clone(),
            outcome: class,
            depth: None,
        });
        match class {
            Class::Placed => {
                let candidates: Vec<&HostRec> = hosts
                    .iter()
                    .filter(|(_, c)| *c == HostClass::Candidate)
                    .map(|(h, _)| *h)
                    .collect();
                let choice = Choice {
                    second_choice: &st.policy.second_choice_hosts,
                    balance_cpu: st.policy.balance_cpu,
                    all_default,
                    spill,
                    cpu_millis: n_cpu_millis,
                };
                let (best, ranked) = choose(
                    &candidates,
                    &choice,
                    seeded,
                    |h| physical(h, reqs).unwrap_or(need_mb),
                    now,
                )
                .expect("a placed region has a candidate");
                let Some(n) = spill else {
                    let mut plan = finish(best, Binding::New, outcomes);
                    plan.ranked = ranked;
                    return Ok(plan);
                };
                if best.waves() >= n {
                    busy_hosts.extend(candidates.into_iter().cloned());
                }
                found.push((i, best, best.waves(), ranked));
            }
            // After a region with a candidate, a region without one is skipped, never a
            // refusal (ADR 0130).
            Class::Unconfirmed if found.is_empty() => {
                count_full(st, reg, &outcomes, &ask);
                return Err(refused(
                    "region_unconfirmed",
                    format!("region {region} has a host that served these requirements and does not answer; no other region was tried"),
                    &outcomes,
                ));
            }
            Class::Ineligible if i == 0 => {
                return Err(refuse_first_region(st, reg, namespace, region, reqs, &ask));
            }
            Class::Unconfirmed | Class::Full | Class::Ineligible | Class::Busy => {}
        }
    }
    // Only a spilling walk gets here with a region found: the score decides, a later region
    // winning with a strictly lower one.
    let n = spill.unwrap_or(0);
    let score = |(i, _, waves, _): &(usize, &HostRec, u32, Option<Ranked>)| {
        waves.saturating_add((*i as u32).saturating_mul(n))
    };
    let mut winner: Option<&(usize, &HostRec, u32, Option<Ranked>)> = None;
    for f in &found {
        if winner.is_none_or(|w| score(f) < score(w)) {
            winner = Some(f);
        }
    }
    if let Some(&(won, host, _, ref ranked)) = winner {
        // The regions after the winner were not needed. Before it, a region with a candidate
        // lost to its queue: a region below the threshold is never beaten by a later one.
        outcomes.truncate(won + 1);
        for &(i, _, waves, _) in found.iter().filter(|(i, ..)| *i < won) {
            outcomes[i].outcome = Class::Busy;
            outcomes[i].depth = Some(waves);
        }
        let mut plan = finish(host, Binding::New, outcomes);
        plan.busy_hosts = busy_hosts;
        plan.ranked = ranked.clone();
        return Ok(plan);
    }
    count_full(st, reg, &outcomes, &ask);
    Err(refused(
        "regions_full",
        "no listed region has room for these requirements".into(),
        &outcomes,
    ))
}

fn owner(k: &str, role: Role) -> String {
    format!("{k}#{}", role.as_str())
}

/// Takes the decision into the registry: the pin, a hold per requirement, the record.
#[allow(clippy::too_many_arguments)]
fn commit(
    st: &AppState,
    reg: &mut Registry,
    namespace: &str,
    id: &str,
    request: Request,
    fingerprint: String,
    plan: Plan,
    now: DateTime<Utc>,
) -> Result<Decision, Refusal> {
    if reg.peer_loss_pending(&plan.host) {
        return Err(conflict(
            "admission host has a pending permanent-loss claim",
        ));
    }
    // The flag matters to the decision alone: a fleet rolled back past ADR 0130 could not load
    // a record that carries it.
    let request = Request {
        spill_when_busy: false,
        ..request
    };
    match plan.binding {
        Binding::New => {
            reg.pin(namespace, &plan.host);
            if let Some(ranked) = &plan.ranked {
                ranked.log(namespace, &plan.host);
            }
        }
        Binding::Existing => reg.note_namespace_create(namespace),
    }
    let k = key(namespace, id);
    if let Some(host) = reg.hosts.get(&plan.host).cloned() {
        for r in &request.requirements {
            if let Some(mb) = host.reservation_mb(r.size.memory_mb) {
                let need = (mb, disk_need(r.volume_gb), r.size.cpu_millis());
                reg.hold_for(
                    &host.id,
                    need,
                    owner(&k, r.role),
                    now + st.policy.admission_hold,
                );
            }
        }
    }
    let decision = Decision {
        volume: plan.volume,
        region: plan.region,
        host: plan.host,
        binding: plan.binding,
        mode: plan.mode,
        seed: plan.seed,
        regions: plan.regions,
    };
    reg.sandbox_admissions.insert(
        k,
        Admission {
            namespace: namespace.into(),
            request_id: id.into(),
            fingerprint,
            request: None,
            mode: decision.mode,
            host: Some(decision.host.clone()),
            phase: Phase::Pending,
            at: Some(now),
            kind: Kind::Placement,
            placement: Some(Record {
                request,
                decision: decision.clone(),
                dispatched: Vec::new(),
            }),
        },
    );
    Ok(decision)
}

/// The stored decision for the same id and body; a different body or kind, or an id cancelled
/// or expired, is 409.
fn replay(
    reg: &Registry,
    namespace: &str,
    id: &str,
    fingerprint: &str,
) -> Result<Option<Decision>, Refusal> {
    let Some(a) = reg.sandbox_admissions.get(&key(namespace, id)) else {
        return Ok(None);
    };
    match a.phase {
        Phase::Cancelled => return Err(conflict("admission was cancelled")),
        Phase::Expired => return Err(conflict("admission expired")),
        _ => {}
    }
    match (&a.placement, a.fingerprint == fingerprint) {
        (Some(p), true) => Ok(Some(p.decision.clone())),
        _ => Err(conflict("admission request identity conflict")),
    }
}

/// Reads hosts afresh, in parallel: the candidates of the regions found busy (ADR 0130), and
/// `landing`, the host a new namespace is about to be pinned to (ADR 0169). A host read, or heard
/// from, less than a second ago keeps its figures, so a burst of creates costs each host one read
/// a second. A busy host that does not answer within `placement.busy_read_ms` keeps them too; the
/// landing host is given `placement.suspect_read_ms`, and one that stays silent is a suspect.
async fn read_fresh(st: &AppState, busy: Vec<HostRec>, landing: Option<HostRec>) {
    let fresh = std::time::Duration::from_secs(1);
    let busy_within = std::time::Duration::from_millis(st.cfg.placement.busy_read_ms);
    let landing_within = std::time::Duration::from_millis(st.cfg.placement.suspect_read_ms);
    let landing_id = landing.as_ref().map(|h| h.id.clone());
    let now = std::time::Instant::now();
    let due: Vec<HostRec> = {
        let mut reads = st.busy_reads.lock().unwrap();
        reads.retain(|_, at| now.duration_since(*at) < fresh);
        busy.into_iter()
            .chain(landing)
            .filter(|h| {
                let heard = Utc::now() - h.last_seen < Duration::from_std(fresh).unwrap();
                !heard && reads.insert(h.id.clone(), now).is_none()
            })
            .collect()
    };
    futures::future::join_all(due.iter().map(|h| async {
        if landing_id.as_deref() == Some(h.id.as_str()) {
            if !crate::locate::refresh_within(st, h, landing_within, "read").await {
                st.reg.lock().unwrap().mark_suspect(&h.id, "read");
            }
        } else {
            crate::locate::refresh_within(st, h, busy_within, "read").await;
        }
    }))
    .await;
}

/// `PUT /v1/namespaces/{ns}/admissions/{id}`: the placement decision for the namespace's first
/// requirements (ADR 0128).
pub(crate) async fn admit(
    State(st): S,
    Path((namespace, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<Request>,
) -> Result<Json<Decision>, Refusal> {
    authenticated(&st)?;
    let will_retry = crate::create::will_retry(&headers);
    check_ids(&namespace, &id)?;
    validate(&request)?;
    crate::move_fence::guard(&st.reg.lock().unwrap(), &[&namespace], &[], &[])?;
    // Struct serialization gives stable field order, independent of caller JSON key order.
    let fingerprint = serde_json::to_string(&request).expect("request serializes");
    let prior = replay(&st.reg.lock().unwrap(), &namespace, &id, &fingerprint)?;
    if let Some(decision) = prior {
        st.save().await.map_err(registry_error)?;
        return Ok(Json(decision));
    }
    // A seed is asked of its host over the network, so before the lock. One that fails is
    // left out: the placement is cold, never a refusal.
    if !st.cfg.placement.volume_lineages
        && request
            .requirements
            .iter()
            .any(|requirement| requirement.volume_from.is_some())
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "volume_from requires the fleet volume lineage capability",
        ));
    }
    let offered: &[Selector] = request
        .requirements
        .iter()
        .find(|r| r.role == Role::Consumer)
        .map_or(&[], |r| r.sandbox_seeds.as_slice());
    let size = request
        .requirements
        .iter()
        .find(|r| r.role == Role::Consumer)
        .map(|r| r.size)
        .unwrap_or_default();
    let checks = offered.iter().map(|selector| {
        let st = &st;
        let id = &id;
        async move {
            let seed = api::SandboxSeed {
                machine_id: selector.machine_id.clone(),
                snapshot: selector.snapshot.clone(),
                generation: selector.generation.clone(),
                request_id: id.clone(),
            };
            crate::create::check_sandbox_selector(st, &seed, size)
                .await
                .ok()
                .map(|host| (selector.clone(), host))
        }
    });
    let seeds: Vec<Checked> = futures::future::join_all(checks)
        .await
        .into_iter()
        .flatten()
        .collect();
    // The decision from the figures in memory. A region found busy is confirmed by a fresh read
    // of its hosts, and the host a new namespace lands on is read too, so one that cannot be
    // reached is passed over (ADR 0169). Outside the lock, then decided once more; that decision
    // is final (ADR 0130). A namespace already pinned stays on its host and is not read for.
    let (busy, landing) = {
        let reg = st.reg.lock().unwrap();
        match replay(&reg, &namespace, &id, &fingerprint)? {
            Some(_) => (Vec::new(), None),
            None => {
                let plan = decide(
                    &st,
                    &reg,
                    &namespace,
                    &request,
                    &seeds,
                    Utc::now(),
                    will_retry,
                )?;
                let landing = reg
                    .hosts
                    .get(&plan.host)
                    .filter(|_| plan.binding == Binding::New);
                (plan.busy_hosts, landing.cloned())
            }
        }
    };
    if !busy.is_empty() || landing.is_some() {
        read_fresh(&st, busy, landing).await;
    }
    let decision = {
        let mut reg = st.reg.lock().unwrap();
        crate::move_fence::guard(&reg, &[&namespace], &[], &[])?;
        if let Some(decision) = replay(&reg, &namespace, &id, &fingerprint)? {
            decision
        } else {
            let now = Utc::now();
            let plan = decide(&st, &reg, &namespace, &request, &seeds, now, will_retry)?;
            if let Some(first) = plan.regions.iter().find(|o| o.outcome == Class::Busy) {
                st.spills.count(&first.region, &plan.region);
            }
            commit(
                &st,
                &mut reg,
                &namespace,
                &id,
                request,
                fingerprint,
                plan,
                now,
            )?
        }
    };
    st.save().await.map_err(registry_error)?;
    Ok(Json(decision))
}

/// The record of a live admission: one cancelled or expired answers 409.
fn live(a: &Admission) -> Result<&Record, Refusal> {
    match a.phase {
        Phase::Cancelled => Err(conflict("admission cancelled")),
        Phase::Expired => Err(conflict("admission expired")),
        _ => a
            .placement
            .as_ref()
            .ok_or_else(|| conflict("admission cancelled")),
    }
}

/// Whether the create is the admitted `consumer` (ADR 0128), on the namespace's pin.
pub(super) fn check_create(
    reg: &Registry,
    a: &Admission,
    req: &api::CreateMachineRequest,
) -> Result<(), Refusal> {
    let record = live(a)?;
    let mismatch = || conflict("create placement admission mismatch");
    let want = record.requirement(Role::Consumer).ok_or_else(mismatch)?;
    let decision = &record.decision;
    let seeded = decision.seed.is_some();
    if req.region != decision.region
        || req.size != want.size
        || req.volume.as_ref().map(|v| v.size_gb) != want.volume_gb
        || api::class_name(&req.runtime_class) != api::class_name(&want.runtime_class)
        || req.egress.as_ref().is_some_and(|e| e.siblings) != want.egress_siblings
        || (!seeded && req.template_build.as_deref() != want.memory_profile.as_deref())
        || req.fork.is_some()
        || req.restore.is_some()
    {
        return Err(mismatch());
    }
    match (
        &want.volume_from,
        req.volume.as_ref().and_then(|volume| volume.from.as_ref()),
    ) {
        (None, None) => {}
        (None, Some(from)) if from.empty => {}
        (Some(source), Some(from))
            if from.lineage == source.lineage
                && if decision.volume.as_ref().is_some_and(|volume| volume.hit) {
                    !from.empty
                } else {
                    from.empty
                } => {}
        (Some(_), None) if !decision.volume.as_ref().is_some_and(|volume| volume.hit) => {}
        _ => return Err(mismatch()),
    }
    match (&req.sandbox_seed, &decision.seed) {
        (None, None) => {}
        (Some(seed), Some(admitted))
            if seed.request_id == a.request_id
                && seed.machine_id == admitted.machine_id
                && seed.snapshot == admitted.snapshot
                && seed.generation == admitted.generation => {}
        _ => return Err(conflict("create selector differs from admission")),
    }
    if reg.namespaces.get(&req.namespace) != Some(&decision.host) {
        return Err(conflict("admitted namespace pin changed"));
    }
    Ok(())
}

/// The role a gateway or quota `PUT` with a placement id dispatches, after the checks: the
/// admission is live, in the request's region, on the namespace's pin, and a gateway is the
/// admitted `gateway`. `None`: a quota, which ends cancellation and consumes no requirement.
/// `Ok(None)` for an id that is not a placement admission's.
pub(crate) fn check_namespace_put(
    reg: &Registry,
    namespace: &str,
    id: &str,
    region: &str,
    gateway: Option<&api::GatewaySpec>,
) -> Result<Option<Option<Role>>, Refusal> {
    let Some(a) = reg.sandbox_admissions.get(&key(namespace, id)) else {
        return Ok(None);
    };
    if a.kind != Kind::Placement {
        return Ok(None);
    }
    let record = live(a)?;
    let mismatch = || conflict("gateway placement admission mismatch");
    if region != record.decision.region
        || reg.namespaces.get(namespace) != Some(&record.decision.host)
    {
        return Err(mismatch());
    }
    let Some(spec) = gateway else {
        return Ok(Some(None));
    };
    let want = record.requirement(Role::Gateway).ok_or_else(mismatch)?;
    if spec.size() != want.size || spec.volume_gb != want.volume_gb {
        return Err(mismatch());
    }
    Ok(Some(Some(Role::Gateway)))
}

/// A dispatch under the admission, before the host is asked (ADR 0128): the requirement's own
/// hold is counted as free while the host's room is checked, so the room is not counted twice;
/// if it is not there the hold is put back and the answer is 503 `capacity`, with the role not
/// marked. `role` `None` is a quota, which only ends cancellation. A role dispatched before is
/// the caller's retry: no hold taken over, no check. `true`: this call marked the role
/// dispatched.
pub(crate) fn dispatch(
    st: &AppState,
    reg: &mut Registry,
    namespace: &str,
    id: &str,
    role: Option<Role>,
    host: &str,
    ask: &Ask,
) -> Result<bool, Refusal> {
    let k = key(namespace, id);
    let done = reg
        .sandbox_admissions
        .get(&k)
        .and_then(|a| a.placement.as_ref())
        .zip(role)
        .is_some_and(|(p, role)| p.dispatched.contains(&role));
    if let (Some(role), false) = (role, done) {
        let taken = reg.take_over_hold(host, &owner(&k, role));
        let room = reg.hosts.get(host).is_some_and(|h| {
            h.reservation_mb(ask.memory_mb)
                .is_some_and(|mb| h.has_room(mb, ask.disk_mb, ask.cpu_millis))
        });
        if !room {
            if let Some(hold) = taken {
                reg.restore_hold(host, hold);
            }
            let resource = reg
                .host_shortage(host, ask.memory_mb, ask.disk_mb, ask.cpu_millis)
                .unwrap_or(Resource::Memory);
            let region = reg.hosts.get(host).map_or("", |h| h.region.as_str());
            unschedulable(st, reg, region, resource, ask, Some(host));
            return Err(err(
                StatusCode::SERVICE_UNAVAILABLE,
                "capacity",
                format!("host {host} has no room for this {}", ask.what),
            ));
        }
        if let Some(hold) = &taken {
            reg.forget_placed(host, hold.id);
        }
    }
    if let Some(a) = reg.sandbox_admissions.get_mut(&k) {
        // The window counts from the last change: the first dispatch, or a role newly marked.
        // A retry, or a quota `PUT` repeated, changes nothing and does not extend it.
        let mut changed = a.phase != Phase::Dispatched;
        a.phase = Phase::Dispatched;
        if let (Some(p), Some(role)) = (a.placement.as_mut(), role) {
            if !p.dispatched.contains(&role) {
                p.dispatched.push(role);
                changed = true;
            }
        }
        if changed {
            a.at = Some(Utc::now());
        }
    }
    Ok(role.is_some() && !done)
}

/// Ends the pending placement admissions left alone for `window` since their last change: the
/// fence and the holds go, the id stays as a tombstone for another window (ADR 0128, ADR 0119).
/// A role already dispatched is not undone. A seed admission is never expired: it fences until
/// its create is dispatched or it is cancelled, as before placement admission.
pub(super) fn expire(reg: &mut Registry, now: DateTime<Utc>, window: chrono::Duration) {
    let due: Vec<String> = reg
        .sandbox_admissions
        .iter()
        .filter(|(_, a)| {
            a.kind == Kind::Placement && a.pending() && a.at.is_some_and(|at| now - at >= window)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in due {
        if let Some(a) = reg.sandbox_admissions.get_mut(&k) {
            a.phase = Phase::Expired;
            a.at = Some(now);
        }
        reg.release_owned(&format!("{k}#"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A region's pick with `placement.balance_cpu` off.
    fn pick<'a>(
        candidates: impl Iterator<Item = &'a HostRec>,
        all_default: bool,
        seeded: impl Fn(&HostRec) -> bool,
        spill: Option<u32>,
        second_choice: &[String],
    ) -> &'a HostRec {
        let choice = Choice {
            second_choice,
            balance_cpu: false,
            all_default,
            spill,
            cpu_millis: 0,
        };
        let candidates: Vec<&HostRec> = candidates.collect();
        choose(&candidates, &choice, seeded, |_| 0, Utc::now())
            .expect("a candidate")
            .0
    }

    fn outcome(value: serde_json::Value) -> Outcome {
        serde_json::from_value(value).unwrap()
    }

    /// An outcome this release does not know, read back from a stored decision, is `full`; a
    /// `busy` one keeps its depth and is written back as it was (ADR 0130).
    #[test]
    fn an_unknown_outcome_reads_as_full() {
        let unknown = outcome(serde_json::json!({"region": "r", "outcome": "spilled"}));
        assert_eq!(unknown.outcome, Class::Full);
        assert_eq!(unknown.depth, None);
        let full = outcome(serde_json::json!({"region": "r", "outcome": "full"}));
        assert_eq!(full.outcome, Class::Full);
        let busy = serde_json::json!({"region": "r", "outcome": "busy", "depth": 3});
        let read = outcome(busy.clone());
        assert_eq!((read.outcome, read.depth), (Class::Busy, Some(3)));
        assert_eq!(serde_json::to_value(&read).unwrap(), busy);
        let placed = outcome(serde_json::json!({"region": "r", "outcome": "placed"}));
        assert_eq!(serde_json::to_value(&placed).unwrap()["outcome"], "placed");
        assert!(serde_json::to_value(&placed)
            .unwrap()
            .get("depth")
            .is_none());
    }

    /// With every other key tied, the region's pick takes the lowest share of memory used, not
    /// the most free memory (ADR 0132).
    #[test]
    fn the_pick_prefers_the_lowest_share_of_memory_used() {
        let host = |id: &str, cap: u32, used: u32| {
            let mut h = HostRec {
                id: id.into(),
                ..Default::default()
            };
            h.capacity.memory_mb = cap;
            h.used.memory_mb = used;
            h
        };
        let hosts = [host("big", 120_000, 36_000), host("small", 55_000, 0)];
        let best = pick(hosts.iter(), false, |_| false, None, &[]);
        assert_eq!(best.id, "small");
    }

    /// Fewer whole waves come before the share: a host with a queue loses to a fuller one with none.
    #[test]
    fn fewer_waves_precede_the_share() {
        let host = |id: &str, used: u32, queue: u32| {
            let mut h = HostRec {
                id: id.into(),
                boots_at_once: Some(2),
                boot_queue: Some(queue),
                ..Default::default()
            };
            h.capacity.memory_mb = 100_000;
            h.used.memory_mb = used;
            h
        };
        let hosts = [host("queued", 0, 4), host("fuller", 90_000, 0)];
        let best = pick(hosts.iter(), false, |_| false, Some(5), &[]);
        assert_eq!(best.id, "fuller");
    }

    /// A host with a probed service down loses to another when the other keys tie (ADR 0133).
    #[test]
    fn the_pick_avoids_a_host_with_a_service_down() {
        let host = |id: &str, used: u32, avoided: bool| {
            let mut h = HostRec {
                id: id.into(),
                ..Default::default()
            };
            h.capacity.memory_mb = 100_000;
            h.used.memory_mb = used;
            if avoided {
                h.conditions = vec![api::Condition {
                    kind: "registry".into(),
                    status: true,
                    since: Utc::now(),
                    message: "down".into(),
                    effect: Some(api::ConditionEffect::Avoid),
                }];
            }
            h
        };
        let hosts = [host("empty", 0, true), host("fuller", 90_000, false)];
        assert_eq!(pick(hosts.iter(), false, |_| false, None, &[]).id, "fuller");
        let all = [host("empty", 0, true), host("fuller", 90_000, true)];
        assert_eq!(pick(all.iter(), false, |_| false, None, &[]).id, "empty");
    }

    /// A second choice loses to a fuller host when the other keys tie, and wins on any key before
    /// the share: the seed, fewer waves (ADR 0184).
    #[test]
    fn the_pick_takes_a_second_choice_after_the_others() {
        let host = |id: &str, used: u32, queue: u32| {
            let mut h = HostRec {
                id: id.into(),
                boots_at_once: Some(2),
                boot_queue: Some(queue),
                ..Default::default()
            };
            h.capacity.memory_mb = 100_000;
            h.used.memory_mb = used;
            h
        };
        let second = ["empty".to_string()];
        let hosts = [host("empty", 0, 0), host("fuller", 80_000, 0)];
        let none = |_: &HostRec| false;
        assert_eq!(pick(hosts.iter(), false, none, None, &[]).id, "empty");
        assert_eq!(pick(hosts.iter(), false, none, None, &second).id, "fuller");
        assert_eq!(
            pick(hosts[..1].iter(), false, none, None, &second).id,
            "empty"
        );
        let seeded = |h: &HostRec| h.id == "empty";
        assert_eq!(pick(hosts.iter(), false, seeded, None, &second).id, "empty");
        let queued = [host("empty", 0, 0), host("fuller", 80_000, 4)];
        assert_eq!(
            pick(queued.iter(), false, none, Some(5), &second).id,
            "empty"
        );
    }

    /// A host the fleet could not reach loses to one it could, even with the seed (ADR 0169); with
    /// no other, it is still picked.
    #[test]
    fn a_suspect_host_loses_even_with_the_seed_but_is_still_picked_alone() {
        let host = |id: &str, suspect: bool| {
            let mut h = HostRec {
                id: id.into(),
                suspect,
                ..Default::default()
            };
            h.capacity.memory_mb = 100_000;
            h
        };
        let hosts = [host("seeded", true), host("reachable", false)];
        let seeded = |h: &HostRec| h.id == "seeded";
        assert_eq!(pick(hosts.iter(), false, seeded, None, &[]).id, "reachable");
        let all = [host("seeded", true), host("other", true)];
        assert_eq!(pick(all.iter(), false, seeded, None, &[]).id, "seeded");
    }

    fn admitted(volume_from: Option<VolumeSource>, hit: bool) -> (Registry, Admission) {
        let mut registry = Registry::default();
        registry.pin("ns", "h1");
        let requirement = Requirement {
            role: Role::Consumer,
            size: api::Size {
                vcpus: 1,
                memory_mb: 256,
                cpu_millis: None,
            },
            volume_gb: Some(1),
            volume_from,
            runtime_class: String::new(),
            memory_profile: None,
            egress_siblings: false,
            sandbox_seeds: Vec::new(),
        };
        let record = Record {
            request: Request {
                regions: vec!["bhs".into()],
                requirements: vec![requirement],
                spill_when_busy: false,
            },
            decision: Decision {
                volume: Some(VolumeDecision { hit, reason: None }),
                region: "bhs".into(),
                host: "h1".into(),
                binding: Binding::New,
                mode: Mode::Cold,
                seed: None,
                regions: Vec::new(),
            },
            dispatched: Vec::new(),
        };
        let admission = Admission {
            namespace: "ns".into(),
            request_id: "req_one".into(),
            fingerprint: String::new(),
            request: None,
            mode: Mode::Cold,
            host: None,
            phase: Phase::Pending,
            at: Some(Utc::now()),
            kind: Kind::Placement,
            placement: Some(record),
        };
        (registry, admission)
    }

    fn create_source(lineage: &str, empty: bool) -> api::CreateMachineRequest {
        api::CreateMachineRequest {
            namespace: "ns".into(),
            name: "machine".into(),
            image: "image".into(),
            region: "bhs".into(),
            size: api::Size {
                vcpus: 1,
                memory_mb: 256,
                cpu_millis: None,
            },
            volume: Some(api::VolumeSpec {
                size_gb: 1,
                mount: "/cache".into(),
                from: Some(Box::new(api::LineageSource {
                    lineage: lineage.into(),
                    empty,
                })),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn create_matches_only_its_admitted_lineage_or_an_admitted_empty_fallback() {
        let source = VolumeSource {
            lineage: "cache_main".into(),
            host: "h1".into(),
        };
        let (reg, miss) = admitted(None, false);
        assert!(check_create(&reg, &miss, &create_source("cache_main", true)).is_ok());
        assert!(check_create(&reg, &miss, &create_source("cache_main", false)).is_err());

        let (reg, hit) = admitted(Some(source.clone()), true);
        assert!(check_create(
            &reg,
            &hit,
            &api::CreateMachineRequest {
                volume: Some(api::VolumeSpec {
                    size_gb: 1,
                    mount: "/cache".into(),
                    from: None
                }),
                ..create_source("cache_main", false)
            }
        )
        .is_err());
        assert!(check_create(&reg, &hit, &create_source("cache_main", false)).is_ok());
        assert!(check_create(&reg, &hit, &create_source("cache_main", true)).is_err());
        assert!(check_create(&reg, &hit, &create_source("another", false)).is_err());

        let (reg, miss) = admitted(Some(source), false);
        assert!(check_create(&reg, &miss, &create_source("cache_main", true)).is_ok());
        assert!(check_create(&reg, &miss, &create_source("cache_main", false)).is_err());
    }
}
