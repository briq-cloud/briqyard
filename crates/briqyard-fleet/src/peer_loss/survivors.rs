use super::*;
use api::move_reader::{HostLossPredecessor, SettlePeerLoss};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    url: String,
    predecessor: HostLossPredecessor,
    pub(super) daemon: String,
}

impl Binding {
    pub(crate) fn matches_receipt(&self, predecessor: &HostLossPredecessor, daemon: &str) -> bool {
        self.predecessor == *predecessor && self.daemon == daemon
    }

    pub(super) fn valid(&self) -> bool {
        safe_url(&self.url)
            && !self.predecessor.tls_fingerprint.is_empty()
            && self.predecessor.valid()
            && api::valid_id(&self.daemon)
    }

    fn matches(&self, host: &HostRec) -> bool {
        self.url == host.url
            && host_identity_pin(&host.tls_fingerprint).is_ok_and(|pin| {
                self.predecessor.matches(
                    &pin,
                    host.enrollment.as_ref().map(enrollment::Enrollment::id),
                )
            })
    }
}

fn safe_url(raw: &str) -> bool {
    reqwest::Url::parse(raw).is_ok_and(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

pub(super) struct Observed {
    host: HostRec,
    pub(super) binding: Binding,
}

pub(super) fn surviving_host<'a>(identity: &'a MoveIdentity, lost: &str) -> &'a str {
    if identity.source == lost {
        &identity.target
    } else {
        &identity.source
    }
}

pub(super) fn ids<'a>(claim: &'a Claim, lost: &str) -> BTreeSet<&'a str> {
    claim
        .operations
        .iter()
        .map(|identity| surviving_host(identity, lost))
        .collect()
}

pub(super) fn same_member(a: &HostRec, b: &HostRec) -> bool {
    a.id == b.id
        && a.state == b.state
        && a.url == b.url
        && a.token == b.token
        && a.tls_fingerprint == b.tls_fingerprint
        && a.enrollment.as_ref().map(enrollment::Enrollment::id)
            == b.enrollment.as_ref().map(enrollment::Enrollment::id)
}

fn changed() -> Refusal {
    refusal(
        StatusCode::CONFLICT,
        "survivor_changed",
        "a survivor does not match the durable loss binding",
    )
}

fn unavailable(message: impl Into<String>) -> Refusal {
    refusal(StatusCode::SERVICE_UNAVAILABLE, "survivor_unknown", message)
}

pub(super) fn recheck(
    reg: &Registry,
    survivors: &BTreeMap<String, Observed>,
) -> Result<(), Refusal> {
    if survivors.values().any(|member| {
        reg.hosts
            .get(&member.host.id)
            .is_none_or(|current| !same_member(&member.host, current))
    }) {
        return Err(changed());
    }
    Ok(())
}

pub(super) async fn observe(
    st: &AppState,
    lost: &str,
    claim: &Claim,
    expected: Option<&BTreeMap<String, Binding>>,
) -> Result<BTreeMap<String, Observed>, Refusal> {
    let ids = ids(claim, lost);
    if expected.is_some_and(|bindings| !bindings.keys().map(String::as_str).eq(ids.iter().copied()))
    {
        return Err(changed());
    }
    let hosts = {
        let reg = st.reg.lock().unwrap();
        ids.into_iter()
            .map(|id| {
                let host = reg
                    .hosts
                    .get(id)
                    .ok_or_else(|| unavailable("survivor is not registered"))?;
                if expected.is_some_and(|bindings| {
                    bindings
                        .get(id)
                        .is_none_or(|binding| !binding.matches(host))
                }) {
                    return Err(changed());
                }
                if host.state == "down"
                    || host.withdrawn()
                    || host.tls_fingerprint.is_empty()
                    || !safe_url(&host.url)
                {
                    return Err(unavailable("an available, TLS-pinned survivor is required"));
                }
                Ok(host.clone())
            })
            .collect::<Result<Vec<_>, Refusal>>()?
    };
    let mut observed = BTreeMap::new();
    for host in hosts {
        let status = pinned_request(st, &host, Method::GET, "/v1/status")?
            .send()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        if !status.status().is_success() {
            return Err(unavailable("survivor status failed"));
        }
        let status: serde_json::Value = status
            .json()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        let daemon = status["host_id"]
            .as_str()
            .filter(|id| api::valid_id(id))
            .ok_or_else(|| unavailable("survivor status lacks valid daemon identity"))?;
        let binding = Binding {
            url: host.url.clone(),
            predecessor: HostLossPredecessor {
                tls_fingerprint: host_identity_pin(&host.tls_fingerprint)?,
                enrollment_id: host
                    .enrollment
                    .as_ref()
                    .map(enrollment::Enrollment::id)
                    .map(str::to_owned),
            },
            daemon: daemon.to_owned(),
        };
        if expected.is_some_and(|bindings| bindings.get(&host.id) != Some(&binding)) {
            return Err(changed());
        }
        observed.insert(host.id.clone(), Observed { host, binding });
    }
    Ok(observed)
}

pub(super) async fn settle(
    st: &AppState,
    lost: &str,
    claim: &Claim,
    survivors: &BTreeMap<String, Observed>,
) -> Result<Vec<LossOutcome>, Refusal> {
    let mut outcomes = Vec::new();
    for identity in &claim.operations {
        let member = survivors
            .get(surviving_host(identity, lost))
            .ok_or_else(changed)?;
        let fleet_phase = {
            let reg = st.reg.lock().unwrap();
            recheck(&reg, survivors)?;
            let phase = reg
                .fenced_moves
                .iter()
                .find(|m| m.identity == *identity)
                .map(|m| m.phase)
                .ok_or_else(|| {
                    refusal(
                        StatusCode::CONFLICT,
                        "operation_set_changed",
                        "the exact move is no longer registered",
                    )
                })?;
            phase
        };
        let daemon = &member.binding.daemon;
        let req = SettlePeerLoss {
            identity: identity.clone(),
            daemon: daemon.clone(),
            lost_host: lost.to_owned(),
            fleet_phase,
        };
        let response = pinned_request(
            st,
            &member.host,
            Method::POST,
            api::move_reader::SETTLE_PEER_LOSS_PATH,
        )?
        .json(&req)
        .send()
        .await
        .map_err(|e| unavailable(e.to_string()))?;
        if !response.status().is_success() {
            return Err(unavailable("survivor settlement is not confirmed"));
        }
        let proof: HostMove = response
            .json()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        let phase = validate_proof(&proof, identity, daemon, lost)?;
        if !req.allows_receipt(proof.phase) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "settled_phase_conflict",
                "survivor receipt conflicts with the fleet predecessor phase",
            ));
        }
        outcomes.push(LossOutcome {
            fleet: FleetMove {
                format: proof.format,
                identity: identity.clone(),
                phase,
            },
            survivor: proof,
        });
    }
    Ok(outcomes)
}
