//! Placement withdrawal is independent of lifecycle state: a bootstrapped daemon can
//! heartbeat, upgrade and serve existing machines without becoming a placement target.

use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering::Acquire};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Enrollment {
    id: String,
    add_sha256: String,
    released: bool,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) dispatches: std::collections::BTreeMap<String, crate::enrollment_dispatch::Dispatch>,
    // A loaded record is re-synced before serving. In process, the existing registry
    // writer advances this revision only after syncing the file and its parent.
    #[serde(skip)]
    commit: Option<(u64, Arc<AtomicU64>)>,
}

impl Enrollment {
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    fn committed(&self) -> bool {
        self.commit
            .as_ref()
            .is_none_or(|(rev, written)| written.load(Acquire) >= *rev)
    }
}

impl HostRec {
    pub(crate) fn enrollment_committed(&self) -> bool {
        self.enrollment.as_ref().is_none_or(Enrollment::committed)
    }

    pub(crate) fn withdrawn(&self) -> bool {
        self.enrollment
            .as_ref()
            .is_some_and(|e| !e.released || !e.committed())
    }

    pub(crate) fn accepts_enrollment_create(&self) -> bool {
        self.enrollment
            .as_ref()
            .is_some_and(|e| !e.released && e.committed())
    }

    pub(crate) fn placement_state(&self) -> &str {
        if self.state == "ready" && self.withdrawn() {
            "withdrawn"
        } else {
            &self.state
        }
    }
}

pub(super) fn held() -> Refusal {
    err(
        StatusCode::CONFLICT,
        "host_withdrawn",
        "host has an owned enrollment withdrawal",
    )
}

pub(super) fn authenticated(st: &AppState) -> Result<(), Refusal> {
    if !st.cfg.initially_withdrawn_hosts || st.cfg.token.is_empty() {
        return Err(err(
            StatusCode::CONFLICT,
            "enrollment_disabled",
            "initially_withdrawn_hosts and a configured fleet API token are required",
        ));
    }
    Ok(())
}

fn static_conflict(cfg: &config::Config, reg: &Registry, host: &HostRec) -> bool {
    cfg.hosts.iter().any(|h| {
        let id = if h.id.is_empty() { &h.url } else { &h.id };
        !reg.retirements.contains_key(id)
            && (id == &host.id || url_host(&h.url) == url_host(&host.url))
    })
}

pub(super) fn verify_config(cfg: &config::Config, reg: &Registry) -> Result<()> {
    for h in reg.hosts.values() {
        let Some(e) = &h.enrollment else { continue };
        anyhow::ensure!(
            api::valid_id(&h.id)
                && api::valid_host_operation_id(&e.id)
                && e.add_sha256.len() == 64
                && e.add_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid enrollment record for host {}",
            h.id
        );
        anyhow::ensure!(cfg.initially_withdrawn_hosts && !cfg.token.is_empty(),
            "registry contains an enrollment: enable initially_withdrawn_hosts with fleet authentication");
        anyhow::ensure!(
            !h.withdrawn() || !static_conflict(cfg, reg, h),
            "host {} has an enrollment withdrawal and overlapping static configuration",
            h.id
        );
    }
    Ok(())
}

fn receipt(
    st: &AppState,
    id: &str,
    expected: Option<&str>,
) -> Result<api::HostEnrollment, Refusal> {
    let reg = st.reg.lock().unwrap();
    let e = reg
        .hosts
        .get(id)
        .and_then(|h| h.enrollment.as_ref())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "host has no enrollment"))?;
    if expected.is_some_and(|id| id != e.id) {
        return Err(err(
            StatusCode::CONFLICT,
            "enrollment_conflict",
            "host enrollment identity changed",
        ));
    }
    if !e.committed() {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "enrollment_pending",
            "enrollment write is not confirmed on disk; read enrollment status",
        ));
    }
    Ok(api::HostEnrollment {
        host_id: id.into(),
        enrollment_id: e.id.clone(),
        withdrawn: !e.released,
    })
}

fn response(code: StatusCode, body: api::HostEnrollment) -> Response {
    (code, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

pub(super) async fn status(State(st): S, Path(id): Path<String>) -> Result<Response, Refusal> {
    authenticated(&st)?;
    Ok(response(StatusCode::OK, receipt(&st, &id, None)?))
}

pub(super) async fn add(
    State(st): S,
    Json(req): Json<api::AddWithdrawnHostRequest>,
) -> Result<Response, Refusal> {
    authenticated(&st)?;
    if !api::valid_host_operation_id(&req.enrollment_id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "enrollment_id must be 32 lowercase hex digits",
        ));
    }
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&req.host).expect("serializable host"))
    );
    let mut h = hosts::new_added_host(&st.cfg.bootstrap, req.host, Utc::now())?;
    let id = h.id.clone();
    let code = {
        let mut reg = st.reg.lock().unwrap();
        if let Some(prior) = reg.hosts.get(&id).and_then(|h| h.enrollment.as_ref()) {
            if prior.id != req.enrollment_id || prior.add_sha256 != digest {
                return Err(err(
                    StatusCode::CONFLICT,
                    "enrollment_conflict",
                    "host has a different enrollment",
                ));
            }
            StatusCode::OK
        } else {
            hosts::check_new_host(&reg, &h)?;
            if static_conflict(&st.cfg, &reg, &h)
                || reg.hosts.values().any(|h| {
                    h.enrollment
                        .as_ref()
                        .is_some_and(|e| e.id == req.enrollment_id)
                })
            {
                return Err(err(
                    StatusCode::CONFLICT,
                    "enrollment_conflict",
                    "static host or enrollment identity conflict",
                ));
            }
            h.enrollment = Some(Enrollment {
                id: req.enrollment_id.clone(),
                add_sha256: digest,
                released: false,
                dispatches: Default::default(),
                commit: Some((reg.rev() + 1, st.written_rev.clone())),
            });
            reg.hosts.insert(id.clone(), h);
            StatusCode::ACCEPTED
        }
    };
    st.save().await.map_err(registry_error)?;
    let observed = receipt(&st, &id, Some(&req.enrollment_id))?;
    Ok(response(
        if observed.withdrawn {
            code
        } else {
            StatusCode::OK
        },
        observed,
    ))
}

pub(super) async fn readmit(
    State(st): S,
    Path(id): Path<String>,
    Json(req): Json<api::ReadmitHostRequest>,
) -> Result<Response, Refusal> {
    authenticated(&st)?;
    if !api::valid_host_operation_id(&req.enrollment_id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "enrollment_id must be 32 lowercase hex digits",
        ));
    }
    {
        let mut reg = st.reg.lock().unwrap();
        let h = reg
            .hosts
            .get(&id)
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "host not found"))?;
        let e = h
            .enrollment
            .as_ref()
            .filter(|e| e.id == req.enrollment_id)
            .ok_or_else(|| {
                err(
                    StatusCode::CONFLICT,
                    "enrollment_conflict",
                    "host enrollment identity does not match",
                )
            })?;
        if !e.released {
            let _upgrade = st.upgrade.try_lock().map_err(|_| {
                err(
                    StatusCode::CONFLICT,
                    "host_upgrade_busy",
                    "an upgrade is pending",
                )
            })?;
            if !h.accepts_enrollment_create()
                || !matches!(h.state.as_str(), "ready" | "draining")
                || h.capacity.memory_mb == 0
                || Utc::now() - h.last_seen >= st.policy.down_after
                || !h.holds.is_empty()
                || create_replay::host_unresolved(&reg, &id)
            {
                return Err(err(
                    StatusCode::CONFLICT,
                    "host_not_ready",
                    "host must be current with no unresolved dispatch",
                ));
            }
            let revision = reg.rev() + 1;
            let e = reg.hosts.get_mut(&id).unwrap().enrollment.as_mut().unwrap();
            e.released = true;
            e.commit = Some((revision, st.written_rev.clone()));
        }
    }
    st.save().await.map_err(registry_error)?;
    Ok(response(
        StatusCode::OK,
        receipt(&st, &id, Some(&req.enrollment_id))?,
    ))
}
