//! Exact-host creates keep a one-shot dispatch record in the target's enrollment.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Dispatch {
    namespace: String,
    body_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolved_body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
}

impl Dispatch {
    pub(crate) fn unresolved(&self) -> bool {
        self.machine_id.is_none()
    }

    pub(crate) fn unresolved_namespace(&self) -> Option<&str> {
        self.unresolved().then_some(&self.namespace)
    }
}

pub(super) fn unresolved_namespace(reg: &Registry, namespace: &str, except: Option<&str>) -> bool {
    reg.hosts.values().any(|h| {
        Some(h.id.as_str()) != except
            && h.enrollment.as_ref().is_some_and(|e| {
                e.dispatches
                    .values()
                    .any(|d| d.unresolved_namespace() == Some(namespace))
            })
    })
}

fn conflict(why: &str) -> Refusal {
    err(StatusCode::CONFLICT, "conflict", why)
}

pub(super) struct Exact {
    pub host: String,
    url: String,
    tls_fingerprint: String,
    member_token: String,
    client: reqwest::Client,
    id: String,
    body_sha256: String,
    resolved_body_sha256: Option<String>,
}

impl Exact {
    pub fn new(
        st: &AppState,
        host: String,
        headers: &HeaderMap,
        body: &Bytes,
    ) -> Result<Self, Refusal> {
        let mut values = headers.get_all(crate::sandbox_admissions::HEADER).iter();
        let id = values
            .next()
            .and_then(|v| v.to_str().ok())
            .filter(|v| api::valid_sandbox_request_id(v) && values.next().is_none())
            .ok_or_else(|| {
                err(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "expected one placement request id",
                )
            })?;
        let target = {
            let reg = st.reg.lock().unwrap();
            let h = reg.hosts.get(&host).ok_or_else(|| {
                err(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "enrollment host not found",
                )
            })?;
            if !h.accepts_enrollment_create() {
                return Err(conflict("host has no committed active enrollment"));
            }
            h.clone()
        };
        let client = st.client_without_redirects(&target).map_err(|_| {
            err(
                StatusCode::BAD_GATEWAY,
                "host_unreachable",
                "cannot configure enrollment host transport",
            )
        })?;
        Ok(Self {
            host,
            url: target.url,
            tls_fingerprint: target.tls_fingerprint,
            member_token: target.token,
            client,
            id: id.into(),
            body_sha256: format!("{:x}", Sha256::digest(body)),
            resolved_body_sha256: None,
        })
    }

    pub fn check(&self, reg: &Registry, req: &api::CreateMachineRequest) -> Result<(), Refusal> {
        let host = reg.hosts.get(&self.host).ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                "enrollment host not found",
            )
        })?;
        if !self.matches(host) || !host.accepts_enrollment_create() || host.state != "ready" {
            return Err(conflict("host is not ready for an enrollment create"));
        }
        if !api::valid_id(&req.namespace) || !api::valid_name(&req.name) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "invalid enrollment machine namespace or name",
            ));
        }
        if req
            .sandbox_seed
            .as_ref()
            .is_some_and(|s| s.request_id != self.id)
            || req.volume.as_ref().is_some_and(|v| v.from.is_some())
            || reg
                .sandbox_admissions
                .contains_key(&crate::create_replay::key(&req.namespace, &self.id))
            || crate::sandbox_admissions::namespace_pending(reg, &req.namespace)
        {
            return Err(conflict(
                "enrollment create cannot use a separate placement admission",
            ));
        }
        for h in reg.hosts.values() {
            if let Some(d) = h
                .enrollment
                .as_ref()
                .and_then(|e| e.dispatches.get(&self.id))
            {
                if h.id != self.host || d.body_sha256 != self.body_sha256 {
                    return Err(conflict("enrollment request identity conflict"));
                }
                return Err(conflict("enrollment request already dispatched; inspect machines without creating again"));
            }
        }
        if host
            .enrollment
            .as_ref()
            .is_none_or(|e| e.dispatches.values().any(Dispatch::unresolved))
        {
            return Err(conflict("host has an unresolved enrollment create"));
        }
        if reg
            .namespaces
            .get(&req.namespace)
            .is_some_and(|id| id != &self.host)
        {
            return Err(conflict("namespace is pinned to another host"));
        }
        for id in req
            .fork
            .iter()
            .map(|f| &f.machine_id)
            .chain(req.sandbox_seed.iter().map(|s| &s.machine_id))
        {
            if reg.host_of_machine(id).is_none_or(|h| h.id != self.host) {
                return Err(conflict("source is not on the enrollment host"));
            }
        }
        Ok(())
    }

    pub fn record(&self, reg: &mut Registry, namespace: &str) {
        reg.hosts
            .get_mut(&self.host)
            .unwrap()
            .enrollment
            .as_mut()
            .unwrap()
            .dispatches
            .insert(
                self.id.clone(),
                Dispatch {
                    namespace: namespace.into(),
                    body_sha256: self.body_sha256.clone(),
                    resolved_body_sha256: self.resolved_body_sha256.clone(),
                    machine_id: None,
                },
            );
    }

    pub fn resolved(&mut self, forwarded: &Bytes) {
        self.resolved_body_sha256 = Some(format!("{:x}", Sha256::digest(forwarded)));
    }

    pub async fn send(
        &self,
        st: &AppState,
        host: &HostRec,
        method: Method,
        path: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Response {
        if !self.matches(host) {
            return conflict("enrollment source changed").into_response();
        }
        let timeout = if method == Method::GET {
            std::time::Duration::from_secs(5)
        } else {
            FORWARD_TIMEOUT
        };
        let route = if method == Method::POST && path == "/v1/machines" {
            HostRoute::EnrollmentCreate
        } else {
            HostRoute::Forward(path)
        };
        let request = match request_on(Ok(self.client.clone()), host, method, route, headers) {
            Ok(r) => r.body(body).timeout(timeout).build(),
            Err(refused) => return refused.into_response(),
        };
        match request {
            Ok(request) => match self.client.execute(request).await {
                Ok(resp) => {
                    st.reg.lock().unwrap().record_peer_reply(host);
                    if resp.status().is_redirection() {
                        err(
                            StatusCode::BAD_GATEWAY,
                            "host_unreachable",
                            "enrollment host redirected",
                        )
                        .into_response()
                    } else {
                        relay(resp, host).await
                    }
                }
                Err(e) => unreachable_host(host, e),
            },
            Err(e) => unreachable_host(host, e),
        }
    }

    fn matches(&self, host: &HostRec) -> bool {
        self.host == host.id
            && self.url == host.url
            && self.tls_fingerprint == host.tls_fingerprint
            && self.member_token == host.token
    }

    pub fn accept(&self, reg: &mut Registry, machine: &api::Machine) -> Result<(), Refusal> {
        let dispatch = reg
            .hosts
            .get_mut(&self.host)
            .and_then(|h| h.enrollment.as_mut())
            .and_then(|e| e.dispatches.get_mut(&self.id))
            .filter(|d| d.namespace == machine.namespace && d.body_sha256 == self.body_sha256)
            .ok_or_else(|| conflict("enrollment dispatch record changed"))?;
        dispatch.machine_id = Some(machine.id.clone());
        Ok(())
    }
}
