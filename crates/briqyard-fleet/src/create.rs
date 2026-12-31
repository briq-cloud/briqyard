//! Creating a machine: placement, the hold on a host and the refusals.

use super::*;

mod request;

/// A create's hold on its host (ADR 0044) while the request lasts: `made` once the host made
/// the machine; dropped otherwise, the hold given back. A refusal, no answer and a caller that
/// hung up (its handler dropped mid-forward) all end here.
pub(super) struct Held<'a> {
    pub(super) st: &'a AppState,
    pub(super) host: String,
    pub(super) id: u64,
}

impl Held<'_> {
    /// The host made the machine, noted in `reg`, which the caller holds: the hold and what the
    /// caller then writes of the machine are one step to anyone else (a vacate refuses while a
    /// create is unanswered, and finds the machine's id once it is).
    pub(super) fn made(mut self, reg: &mut Registry) {
        reg.made(&self.host, self.id, Utc::now());
        // Ids start at 1: nothing left to release.
        self.id = 0;
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        // Ids start at 1: 0 is a hold the host made, with nothing to release (and the caller of
        // `made` may still hold the registry).
        if self.id == 0 {
            return;
        }
        if let Ok(mut reg) = self.st.reg.lock() {
            reg.release(&self.host, self.id);
        }
    }
}

pub(super) async fn create_machine(
    State(st): S,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    Ok(unmarked(create(st, headers, body, None).await?).await)
}

pub(super) async fn create_machine_on_host(
    State(st): S,
    Path(host): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    crate::enrollment::authenticated(&st)?;
    let exact = crate::enrollment_dispatch::Exact::new(&st, host, &headers, &body)?;
    Ok(unmarked(create(st, headers, body, Some(exact)).await?).await)
}

/// The caller says it sends this create again if the fleet refuses it for capacity without asking
/// a host: such a refusal is not one its own caller got, and is not counted (ADR 0190).
pub(super) fn will_retry(headers: &HeaderMap) -> bool {
    headers
        .get("x-briqyard-will-retry")
        .is_some_and(|v| v == "true")
}

/// Marks a `capacity` refusal of a create that asked no host for the machine: `dispatched: false`,
/// this call made nothing (ADR 0190). Only the fleet says it: `unmarked` takes the field off a
/// host's answer.
fn undispatched(refusal: Refusal) -> Refusal {
    match refusal.code {
        "capacity" => refusal.with_fields(serde_json::json!({ "dispatched": false })),
        _ => refusal,
    }
}

/// A relayed refusal without `dispatched`: the create reached a host, whatever that host says.
async fn unmarked(resp: Response) -> Response {
    if resp.status().is_success() {
        return resp;
    }
    let (parts, data) = read(resp).await;
    Response::from_parts(parts, Body::from(without_field(data, "dispatched")))
}

async fn create(
    st: Arc<AppState>,
    headers: HeaderMap,
    mut body: Bytes,
    mut exact: Option<crate::enrollment_dispatch::Exact>,
) -> Result<Response, Refusal> {
    let mut req = request::decode(&body)?;
    crate::move_fence::guard_create(&st.reg.lock().unwrap(), &req)?;
    if let Some(exact) = &exact {
        exact.check(&st.reg.lock().unwrap(), &req)?;
    }
    let sandbox_profile =
        req.sandbox_seed.is_some() || req.template_build.as_deref() == Some("sandbox-ready-v1");
    if sandbox_profile && st.cfg.token.is_empty() {
        return Err(err(
            StatusCode::CONFLICT,
            "capability_unsupported",
            "sandbox seeds require configured API authentication",
        ));
    }
    if req.sandbox_seed.is_some() {
        let route = crate::create_replay::existing_route(&st.reg.lock().unwrap(), &req)?;
        if let Some(route) = route {
            if exact.is_some() {
                return Err(err(
                    StatusCode::CONFLICT,
                    "conflict",
                    "sandbox request already routed",
                ));
            }
            return crate::create_replay::sandbox_lookup(&st, &req, &headers, route).await;
        }
    }
    if let Some(seed) = &req.sandbox_seed {
        check_selector(&st, seed, req.size, exact.as_ref()).await?;
    }
    if req.fork.is_some() && req.restore.is_some() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "fork and restore are one or the other",
        ));
    }
    if req
        .template_build
        .as_deref()
        .is_some_and(|p| !matches!(p, "init-ready-v1" | "sandbox-ready-v1" | "service-ready-v1"))
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "requested template profile is unsupported",
        ));
    }
    let needs_named_memory = req.template_build.is_some()
        || req.sandbox_seed.is_some()
        || req.fork.as_ref().is_some_and(|f| f.snapshot.is_some());
    let mut named_memory_profile = req
        .template_build
        .clone()
        .unwrap_or_else(|| "init-ready-v1".into());
    if req.fork.as_ref().is_some_and(|f| f.snapshot.is_some()) {
        let document = request::Document::read(&body, "fork")?;
        let (size, snapshot, profile) =
            named_memory_size(&st, req.fork.as_ref().unwrap(), exact.as_ref()).await?;
        named_memory_profile = profile;
        if req.size != api::Size::default() && req.size != size {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "named memory clone keeps its template size",
            ));
        }
        req.size = size;
        req.fork.as_mut().unwrap().snapshot = Some(snapshot.clone());
        body = document.resolve("snapshot", snapshot, Some(size))?;
        if let Some(exact) = &mut exact {
            exact.resolved(&body);
        }
    }
    // A restore without a size takes the backup's (ADR 0057), one without a class takes the
    // backup's too (ADR 0088): both are read from the listing before the placement.
    if let (true, Some(rs)) = (
        req.size == api::Size::default() || req.runtime_class.is_empty(),
        req.restore.as_mut(),
    ) {
        let document = request::Document::read(&body, "restore")?;
        let backup = restore_backup(&st, rs).await?;
        let resolved_size = if req.size == api::Size::default() {
            req.size = backup_size(&backup)?;
            Some(req.size)
        } else {
            None
        };
        if req.runtime_class.is_empty() {
            req.runtime_class = backup.runtime_class.clone();
        }
        // Preserve any fields the forwarding API does not interpret. Pin latest to the exact
        // record whose size and class were read, so a concurrent backup cannot change them.
        rs.backup = backup.id.clone();
        body = document.resolve("backup", backup.id, resolved_size)?;
        if let Some(exact) = &mut exact {
            exact.resolved(&body);
        }
    }
    req.size
        .check()
        .map_err(|why| err(StatusCode::BAD_REQUEST, "invalid", why))?;
    let policy_fork = req.fork.as_ref().is_some_and(|f| f.policy_proof.is_some());
    if policy_fork {
        refuse_policy_fork_shape(&st, &headers, exact.is_some())?;
    }
    let needs = request_body::Capabilities {
        policy_fork,
        siblings: req.egress.as_ref().is_some_and(|e| e.siblings),
        gateway_policy: req
            .egress
            .as_ref()
            .is_some_and(|e| e.gateway_policy.is_some())
            || (req.restore.is_some() && req.egress.is_none()),
    };
    if let Some(exact) = &exact {
        if needs.gateway_policy {
            let host = st
                .reg
                .lock()
                .unwrap()
                .hosts
                .get(&exact.host)
                .cloned()
                .ok_or_else(|| {
                    err(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "enrollment host not found",
                    )
                })?;
            let (status, data) =
                read(source_read(&st, &host, "/v1/status", Some(exact)).await).await;
            let doc = status
                .status
                .is_success()
                .then(|| serde_json::from_slice::<serde_json::Value>(&data).ok())
                .flatten();
            crate::move_fence::latch_host_custody(
                &st,
                &host,
                doc.as_ref()
                    .and_then(|s| s["stopped_move_custody"].as_bool()),
            )
            .await;
            if !doc.is_some_and(|v| v["gateway_policy_v1"] == true) {
                return Err(err(
                    StatusCode::CONFLICT,
                    "capability_unsupported",
                    "enrollment host does not support gateway loaded policies",
                ));
            }
        }
    }
    // Backup listings omit the sealed machine policy. An omitted egress can inherit an
    // opt-in, including explicit-size and latest restores. Only a capable host may read it;
    // callers can provide an explicit strict/open policy to restore on a legacy host.
    let needs_siblings = needs.siblings || (req.restore.is_some() && req.egress.is_none());
    let needs_lineage = req
        .volume
        .as_ref()
        .is_some_and(|volume| volume.from.is_some());
    let placement = registry::Policy {
        require_volume_lineage: needs_lineage,
        require_egress_siblings: needs_siblings,
        require_named_memory: needs_named_memory,
        named_memory_profile: if sandbox_profile {
            "sandbox-ready-v1".into()
        } else {
            named_memory_profile
        },
        runtime_class: req.runtime_class.clone(),
        ..st.policy.clone()
    };
    let ask = Ask {
        namespace: &req.namespace,
        region: &req.region,
        memory_mb: req.size.memory_mb,
        cpu_millis: req.size.cpu_millis(),
        disk_mb: disk_need(req.volume.as_ref().map(|v| v.size_gb)),
        what: "machine",
        // Not an exact-host create: its caller chose the host and is promised no retry.
        will_retry: exact.is_none() && will_retry(&headers),
    };
    let admission_id = crate::sandbox_admissions::header_id(&headers)?;
    enum Placement {
        Replay(crate::create_replay::SandboxRoute),
        Admitted(Box<HostRec>, bool, u64, u64, Option<String>),
    }
    let placement_result = {
        let mut reg = st.reg.lock().unwrap();
        crate::move_fence::guard_create(&reg, &req)?;
        let admission_id = if let Some(exact) = &exact {
            exact.check(&reg, &req)?;
            None
        } else {
            crate::sandbox_admissions::effective_id(&reg, &req, admission_id.as_deref())
        };
        if admission_id.is_none()
            && req
                .volume
                .as_ref()
                .is_some_and(|volume| volume.from.as_ref().is_some_and(|from| !from.empty))
        {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "non-empty volume.from requires a placement admission",
            ));
        }
        crate::sandbox_admissions::check_dispatch(&reg, &req, admission_id.as_deref())?;
        let concurrent = if req.sandbox_seed.is_some() {
            crate::create_replay::existing_route(&reg, &req)?
        } else {
            None
        };
        if let Some(route) = concurrent {
            if exact.is_some() {
                return Err(err(
                    StatusCode::CONFLICT,
                    "conflict",
                    "sandbox request already routed",
                ));
            }
            Placement::Replay(route)
        } else {
            if crate::create_replay::relocation_unresolved(
                &reg,
                &req.namespace,
                reg.namespaces.get(&req.namespace).map(String::as_str),
            ) {
                return Err(err(
                    StatusCode::CONFLICT,
                    "conflict",
                    "namespace has an unresolved sandbox dispatch",
                ));
            }
            let first = !reg.namespaces.contains_key(&req.namespace);
            let source = req
                .fork
                .as_ref()
                .and_then(|f| reg.host_of_machine(&f.machine_id).map(|h| h.id.clone()))
                .or_else(|| {
                    req.sandbox_seed
                        .as_ref()
                        .and_then(|s| reg.host_of_machine(&s.machine_id).map(|h| h.id.clone()))
                });
            // A policy fork goes to its source's host only, into the namespace its gateway placed
            // there first, never anywhere else (ADR 0176).
            if policy_fork {
                let Some(src) = &source else {
                    return Err(err(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "the policy fork's source machine is not known to the fleet",
                    ));
                };
                if reg.namespaces.get(&req.namespace) != Some(src) {
                    return Err(err(
                        StatusCode::CONFLICT,
                        "other_host",
                        format!(
                            "namespace {} is not placed on host {src}, the policy fork's source's: put its gateway with source_machine first",
                            req.namespace
                        ),
                    ));
                }
            }
            // A fork is made on its source's host: into a namespace of another host it cannot be
            // (ADR 0056).
            if let (Some(src), Some(pinned)) = (&source, reg.namespaces.get(&req.namespace)) {
                if src != pinned {
                    return Err(err(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!(
                        "namespace {} is on host {pinned}, the fork's source on host {src}: a fork is made on its source's host",
                        req.namespace
                    ),
                ));
                }
            }
            // The host the request is bound to: a fork's source's, else the namespace's.
            let bound = exact
                .as_ref()
                .map(|e| e.host.clone())
                .or_else(|| source.clone())
                .or_else(|| reg.namespaces.get(&req.namespace).cloned());
            if exact.is_none()
                && bound
                    .as_ref()
                    .and_then(|id| reg.hosts.get(id))
                    .is_some_and(HostRec::withdrawn)
            {
                return Err(err(StatusCode::CONFLICT, "conflict", "host is withdrawn"));
            }
            if needs_named_memory {
                if let Some(host) = bound.as_ref().and_then(|id| reg.hosts.get(id)) {
                    require_memory_profile(
                        host,
                        st.policy.down_after,
                        &placement.named_memory_profile,
                    )?;
                } else {
                    refuse_no_named_memory(&reg, &req.region, &placement.named_memory_profile)?;
                }
            }
            if needs_siblings {
                if let Some(host) = bound.as_ref().and_then(|id| reg.hosts.get(id)) {
                    require_siblings(host)?;
                }
            }
            if needs_siblings && bound.is_none() {
                refuse_no_siblings(&reg, &req.region)?;
            }
            refuse_outside(&reg, bound.as_deref(), &req.namespace, &req.region)?;
            refuse_class(
                &reg,
                bound.as_deref(),
                &req.namespace,
                &req.runtime_class,
                &req.region,
            )?;
            refuse_under_pressure(&st, &reg, bound.as_deref(), &ask).map_err(undispatched)?;
            let plain = first
                && exact.is_none()
                && admission_id.is_none()
                && source.is_none()
                && req.sandbox_seed.is_none()
                && req.fork.is_none()
                && req.restore.is_none()
                && req.template_build.is_none()
                && !needs_lineage
                && !needs.gateway_policy
                && req.ports.is_empty()
                && req.clone_hooks.is_none();
            let chosen = exact
                .as_ref()
                .map(|e| e.host.clone())
                .or(source)
                .or_else(|| {
                    reg.place(
                        &req.namespace,
                        &req.region,
                        ask.memory_mb,
                        ask.disk_mb,
                        ask.cpu_millis,
                        &placement,
                    )
                });
            let Some(host) = chosen.and_then(|id| reg.hosts.get(&id).cloned()) else {
                return Err(undispatched(no_room(&st, &reg, &ask)));
            };
            crate::vacate::refuse_vacated(&reg, &req.namespace, &host.id)?;
            if needs_siblings {
                require_siblings(&host)?;
            }
            if needs_lineage && !host.volume_lineage_v1 {
                return Err(err(
                    StatusCode::CONFLICT,
                    "capability_unsupported",
                    "host has no volume lineage capability",
                ));
            }
            if needs_named_memory {
                require_memory_profile(
                    &host,
                    st.policy.down_after,
                    &placement.named_memory_profile,
                )?;
            }
            let physical = host
                .reservation_mb(ask.memory_mb)
                .ok_or_else(|| undispatched(no_room(&st, &reg, &ask)))?;
            if exact.is_some()
                && (Utc::now() - host.last_seen >= placement.down_after
                    || (first && host.fill() >= placement.fill_ceiling)
                    || !host.has_capabilities(&placement)
                    || !host.has_room(physical, ask.disk_mb, ask.cpu_millis))
            {
                return Err(undispatched(err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacity",
                    "enrollment host is stale or cannot admit the machine",
                )));
            }
            // Under a placement admission the host's room is checked for its requirement before
            // anything is marked or pinned (ADR 0128).
            crate::sandbox_admissions::dispatch_create(
                &st,
                &mut reg,
                &req,
                admission_id.as_deref(),
                &host.id,
                &ask,
            )
            .map_err(undispatched)?;
            if let Some(exact) = &exact {
                exact.record(&mut reg, &req.namespace);
            }
            // A fork's new namespace lives where its source does, as a placement would pin it.
            reg.pin(&req.namespace, &host.id);
            if req.sandbox_seed.is_some() {
                crate::create_replay::insert_route(
                    &mut reg,
                    crate::create_replay::request_route(&req, host.id.clone())?,
                );
            }
            let id = reg.hold(&host.id, physical, ask.disk_mb, ask.cpu_millis);
            reg.bind_hold_namespace(&host.id, id, &req.namespace);
            let token = reg.count_token(&host.id, id);
            if plain {
                reg.note_first_create(&req.namespace, &host.id, Utc::now());
            }
            Placement::Admitted(
                Box::new(host),
                first,
                id,
                reg.namespace_version(&req.namespace),
                token,
            )
        }
    };
    let (host, first, hold, version, token) = match placement_result {
        Placement::Replay(route) => {
            return crate::create_replay::sandbox_lookup(&st, &req, &headers, route).await
        }
        Placement::Admitted(host, first, hold, version, token) => {
            (host, first, hold, version, token)
        }
    };
    let headers = with_count_token(&headers, token.as_deref());
    let hold = Held {
        st: &st,
        host: host.id.clone(),
        id: hold,
    };
    // The pin is written before the host makes anything: a fleet restarted after the create
    // still sends the namespace's next machine there.
    st.save().await.map_err(registry_error)?;
    // A restore may ask for its backup's key while this forward lasts (ADR 0035).
    let restoring = req
        .restore
        .as_ref()
        .map(|rs| st.restores.open(&host.id, rs, std::time::Instant::now()));
    let resp = match &exact {
        Some(exact) => {
            exact
                .send(&st, &host, Method::POST, "/v1/machines", &headers, body)
                .await
        }
        None => {
            if req.sandbox_seed.is_some() {
                forward_direct(
                    &st,
                    &host,
                    Method::POST,
                    "/v1/machines",
                    &headers,
                    body,
                    Call {
                        needs: Some(needs),
                        direct: Some(FORWARD_TIMEOUT),
                    },
                )
                .await
            } else {
                forward_with(
                    &st,
                    &host,
                    Method::POST,
                    "/v1/machines",
                    &headers,
                    body,
                    Some(needs),
                )
                .await
            }
        }
    };
    if let Some(f) = restoring {
        st.restores.close(f);
    }
    let (mut parts, data) = read(resp).await;
    if parts.status.is_success() {
        let machine = serde_json::from_slice::<api::Machine>(&data);
        {
            let mut reg = st.reg.lock().unwrap();
            hold.made(&mut reg);
            if let Some(exact) = &exact {
                let m = machine
                    .as_ref()
                    .ok()
                    .filter(|m| {
                        m.namespace == req.namespace && m.name == req.name && api::valid_id(&m.id)
                    })
                    .ok_or_else(|| {
                        err(
                            StatusCode::BAD_GATEWAY,
                            "host_unreachable",
                            "invalid enrollment create response; dispatch remains unresolved",
                        )
                    })?;
                exact.accept(&mut reg, m)?;
            }
            if let Ok(m) = machine {
                if m.namespace == req.namespace
                    && api::valid_id(&m.id)
                    && req.sandbox_seed.is_some()
                {
                    crate::create_replay::accept_route(
                        &mut reg,
                        &crate::create_replay::request_route(&req, host.id.clone())?,
                    );
                }
                if m.namespace == req.namespace && api::valid_id(&m.id) {
                    reg.note_first_machine(&req.namespace, &host.id, &m.id);
                }
                // Vacated while this create was answered: the machine is the tombstone's, never
                // indexed to the host again.
                reg.index_machine(&m.id, &req.namespace, &host.id);
            }
        }
        // The machine exists: its answer is the caller's, whatever this write does.
        st.save_after_host().await;
        return Ok(Response::from_parts(
            parts,
            Body::from(with_host(data, &host.id)),
        ));
    }
    drop(hold);
    // A host that refused a seed request and then says it recorded nothing for it has settled its
    // route: left unresolved it would fence the namespace and the host for good (ADR 0181).
    let seed_settled = exact.is_none()
        && req.sandbox_seed.is_some()
        && crate::create_replay::certifies_nothing_recorded(parts.status, &data);
    if seed_settled {
        let route = crate::create_replay::request_route(&req, host.id.clone())?;
        if crate::create_replay::host_recorded_nothing(&st, &route, &headers).await {
            {
                let mut reg = st.reg.lock().unwrap();
                crate::create_replay::refuse_route(&mut reg, &route);
                crate::create_replay::refresh_pin(&mut reg, &route);
            }
            st.save_after_host().await;
        }
    }
    let disk_fork = exact.is_none()
        && req.sandbox_seed.is_none()
        && req.fork.as_ref().is_some_and(|f| f.snapshot.is_none());
    let certified = disk_fork
        && parts.status == StatusCode::SERVICE_UNAVAILABLE
        && error_code(&data) == "capacity"
        && serde_json::from_slice::<serde_json::Value>(&data)
            .is_ok_and(|v| v["host_memory_refused"] == true);
    // A plain create has no field to certify it: the host's words tell (ADR 0207).
    let plain_full = exact.is_none()
        && req.sandbox_seed.is_none()
        && req.fork.is_none()
        && parts.status == StatusCode::SERVICE_UNAVAILABLE
        && out_of_room(&data);
    let retry_promised = (certified || plain_full)
        && headers
            .get("x-briqyard-will-retry-host-memory")
            .is_some_and(|v| v == "true");
    if certified {
        parts.headers.insert(
            "x-briqyard-fork-memory-refusal",
            HeaderValue::from_static("true"),
        );
    }
    host_refused(&st, &host.id, &ask, &data, retry_promised);
    // A seed's namespace is made by the daemon before it admits the machine, so its pin stays
    // until the namespace's own cleanup (ADR 0181).
    let first = first && req.sandbox_seed.is_none();
    first_refused(&st, &req.namespace, first, &host.id, version, &data, None).await;
    let data = if disk_fork {
        data
    } else {
        without_field(data, "host_memory_refused")
    };
    Ok(Response::from_parts(parts, Body::from(data)))
}

/// Whether a host's refusal says it is out of committed memory or CPU: the admissions it makes
/// before it records a machine.
fn out_of_room(answer: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(answer).is_ok_and(|v| {
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains(" MB used of ") || e.contains(" CPU millis used of "))
    })
}

/// The backup a restore names (the newest for `latest`), from a listing: its size and class
/// without its environment or sealed contents.
async fn restore_backup(st: &Arc<AppState>, rs: &api::RestoreSpec) -> Result<api::Backup, Refusal> {
    // The store is shared. A restore must remain possible when its original host is down.
    let hosts = {
        let reg = st.reg.lock().unwrap();
        let source = reg.host_of_machine(&rs.machine_id).map(|h| h.id.as_str());
        let mut hosts = reg.ready();
        hosts.sort_by_key(|h| Some(h.id.as_str()) != source);
        hosts
    };
    let mut found = None;
    let mut failure = err(
        StatusCode::SERVICE_UNAVAILABLE,
        "no_host",
        "no ready host can resolve the restore's backup",
    );
    for host in hosts {
        let response = forward(
            st,
            &host,
            Method::GET,
            &format!("/v1/machines/{}/backups", rs.machine_id),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        let (parts, bytes) = read(response).await;
        if !parts.status.is_success() {
            failure = err(
                parts.status,
                "backup_lookup",
                "cannot list the restore's backups to resolve its size and class",
            );
            continue;
        }
        match serde_json::from_slice::<Vec<api::Backup>>(&bytes) {
            Ok(backups) => {
                found = Some(backups);
                break;
            }
            Err(_) => {
                failure = err(
                    StatusCode::BAD_GATEWAY,
                    "host_unreachable",
                    "unreadable backup listing",
                )
            }
        }
    }
    let backups = found.ok_or(failure)?;
    let latest = rs.backup.is_empty() || rs.backup == "latest";
    let backup = backups
        .into_iter()
        .filter(|b| b.machine_id == rs.machine_id && (latest || b.id == rs.backup))
        .max_by(|a, b| a.id.cmp(&b.id))
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                "restore backup not found",
            )
        })?;
    Ok(backup)
}

/// The size a restore inherits from its backup's record.
fn backup_size(backup: &api::Backup) -> Result<api::Size, Refusal> {
    let size = backup.size.ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "this backup has no public size metadata; provide an explicit restore size",
        )
    })?;
    size.check().map_err(|why| {
        err(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("backup size: {why}"),
        )
    })?;
    Ok(size)
}

/// A create bound to a host of another region than it asks: 400, a namespace never spans
/// regions (ADR 0025).
pub(super) fn refuse_outside(
    reg: &Registry,
    host: Option<&str>,
    namespace: &str,
    region: &str,
) -> Result<(), Refusal> {
    match host
        .and_then(|id| reg.hosts.get(id))
        .and_then(|h| h.outside(namespace, region))
    {
        Some(why) => Err(err(StatusCode::BAD_REQUEST, "invalid", why)),
        None => Ok(()),
    }
}

/// A create needing named memory of `profile` in `region`, where no host is ready with it:
/// 409, a configuration is not a shortage.
pub(super) fn refuse_no_named_memory(
    reg: &Registry,
    region: &str,
    profile: &str,
) -> Result<(), Refusal> {
    if reg.hosts.values().any(|h| {
        h.named_memory_fork_v1
            && h.named_memory_profiles.iter().any(|p| p == profile)
            && h.state == "ready"
            && (region.is_empty() || h.region == region)
    }) {
        return Ok(());
    }
    Err(err(
        StatusCode::CONFLICT,
        "capability_unsupported",
        "no host supports named memory templates in the requested region",
    ))
}

/// A create needing `egress.siblings` in `region`, where no host has the capability: 409.
pub(super) fn refuse_no_siblings(reg: &Registry, region: &str) -> Result<(), Refusal> {
    if reg
        .hosts
        .values()
        .any(|host| host.egress_siblings_v1 && (region.is_empty() || host.region == region))
    {
        return Ok(());
    }
    Err(err(
        StatusCode::CONFLICT,
        "capability_unsupported",
        "no host supports egress.siblings in the requested region",
    ))
}

/// A create naming a runtime class (ADR 0088) bound to a host that does not serve it, or with
/// no host to be placed on that does: 400, a configuration is not a shortage a retry cures.
pub(super) fn refuse_class(
    reg: &Registry,
    host: Option<&str>,
    namespace: &str,
    class: &str,
    region: &str,
) -> Result<(), Refusal> {
    if api::class_name(class) == api::DEFAULT_CLASS {
        return Ok(());
    }
    let why = match host.and_then(|id| reg.hosts.get(id)) {
        Some(h) => h.without_class(namespace, class),
        None if host.is_some() => None,
        None => (!reg.hosts.values().any(|h| {
            (region.is_empty() || h.region == region)
                && api::serves_class(&h.runtime_classes, class)
        }))
        .then(|| match region {
            "" => format!("no host serves runtime class {class}"),
            r => format!("no host in region {r} serves runtime class {class}"),
        }),
    };
    match why {
        Some(why) => Err(err(StatusCode::BAD_REQUEST, "invalid", why)),
        None => Ok(()),
    }
}

/// What a placement asks for: what a refusal counts and logs.
pub(super) struct Ask<'a> {
    pub(super) namespace: &'a str,
    pub(super) region: &'a str,
    pub(super) memory_mb: u32,
    pub(super) cpu_millis: u32,
    pub(super) disk_mb: u64,
    /// `machine`, `gateway`, `quota`: for the refusal's message.
    pub(super) what: &'a str,
    /// The caller asks again after a refusal of the fleet's own: logged, not counted.
    pub(super) will_retry: bool,
}

/// No host (of the region asked) with room for a new namespace's machine: 503 `capacity`, which a
/// caller tries again later, counted by what ran out.
pub(super) fn no_room(st: &AppState, reg: &Registry, ask: &Ask) -> Refusal {
    let hosts = match ask.region {
        "" => "no host".to_string(),
        r => format!("no host in region {r}"),
    };
    let resource = reg.shortage(
        ask.region,
        ask.memory_mb,
        ask.disk_mb,
        ask.cpu_millis,
        &st.policy,
    );
    unschedulable(st, reg, ask.region, resource, ask, None);
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "capacity",
        format!("{hosts} has room for this {}", ask.what),
    )
}

/// A create on a host that takes nothing new while a condition is true (ADR 0021): a pinned
/// namespace's host, or a fork's source's. 503 `capacity`, which a caller tries again later,
/// counted as `pressure` in the host's region.
pub(super) fn refuse_under_pressure(
    st: &AppState,
    reg: &Registry,
    host: Option<&str>,
    ask: &Ask,
) -> Result<(), Refusal> {
    let Some(h) = host.and_then(|id| reg.hosts.get(id)) else {
        return Ok(());
    };
    if h.capacity.cpu_millis.is_none() {
        unschedulable(st, reg, &h.region, Resource::Cpu, ask, Some(&h.id));
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "capacity",
            "host must be upgraded to report and enforce CPU millis",
        ));
    }
    match h.pressure() {
        Some(why) => {
            unschedulable(st, reg, &h.region, Resource::Pressure, ask, Some(&h.id));
            Err(err(StatusCode::SERVICE_UNAVAILABLE, "capacity", why))
        }
        None => Ok(()),
    }
}

/// Counts a create refused for want of room and logs it at `warn` (ADR 0042): what ran out, in
/// which region (the host's, or the one asked), what was asked, and the most the region still
/// has on one host.
pub(super) fn unschedulable(
    st: &AppState,
    reg: &Registry,
    region: &str,
    resource: Resource,
    ask: &Ask,
    host: Option<&str>,
) {
    if !ask.will_retry {
        st.refusals
            .count(signals::counted_region(reg, region), resource);
    }
    // An ask of any region could have had a host of any region.
    let largest = reg
        .room(&st.policy)
        .into_iter()
        .filter(|(r, _)| region.is_empty() || r == region)
        .fold(api::Room::default(), |a, (_, (_, l))| api::Room {
            memory_mb: a.memory_mb.max(l.memory_mb),
            disk_mb: a.disk_mb.max(l.disk_mb),
        });
    tracing::warn!(
        resource = resource.as_str(),
        region,
        namespace = ask.namespace,
        host,
        memory_mb = ask.memory_mb,
        disk_mb = ask.disk_mb,
        largest_memory_mb = largest.memory_mb,
        largest_disk_mb = largest.disk_mb,
        will_retry = ask.will_retry,
        "unschedulable"
    );
}

/// A host that answered a forwarded create `capacity`: counted like a refusal of the fleet's
/// own (ADR 0042), once, by what the fleet's figures say the host lacks for the ask. A pinned
/// namespace's host is not checked for room before the forward, so this is the only place its
/// full host is seen. A host that shows room (a quota, no address or port left) is not counted:
/// that is not memory, cpu or disk.
pub(super) fn host_refused(
    st: &AppState,
    host: &str,
    ask: &Ask,
    answer: &[u8],
    retry_promised: bool,
) {
    if error_code(answer) != "capacity" {
        return;
    }
    let reg = st.reg.lock().unwrap();
    if let Some(resource) = reg.host_shortage(host, ask.memory_mb, ask.disk_mb, ask.cpu_millis) {
        let region = reg.hosts.get(host).map_or("", |h| h.region.as_str());
        let ask = Ask {
            will_retry: retry_promised,
            ..*ask
        };
        unschedulable(st, &reg, region, resource, &ask, Some(host));
    }
}

/// The disk a machine is placed for: root disks are thin, a volume takes what it says, plus
/// headroom.
pub(super) fn disk_need(volume_gb: Option<u32>) -> u64 {
    volume_gb.map(|gb| gb as u64 * 1024).unwrap_or(0) + 2048
}

/// A host with no room for a namespace's first machine (or gateway): the pin the request made
/// goes, so a retry is placed afresh. A later one keeps it: the namespace's network is there.
/// A quota write places a namespace for nothing but itself, and its pin goes with a host's
/// answer that certifies nothing was written, an authentication, validation or policy refusal
/// (`quota_status`: 400, 401, 403, 415 or 422). Any other answer (a 5xx, a 409, a transport error) may
/// follow a write, and a retry placed on another host would split the namespace.
pub(super) async fn first_refused(
    st: &AppState,
    namespace: &str,
    first: bool,
    host: &str,
    version: u64,
    answer: &[u8],
    quota_status: Option<StatusCode>,
) {
    let nothing_written =
        quota_status.is_some_and(|s| matches!(s.as_u16(), 400 | 401 | 403 | 415 | 422));
    if first && (nothing_written || error_code(answer) == "capacity") {
        {
            let mut reg = st.reg.lock().unwrap();
            if reg.namespaces.get(namespace).is_some_and(|id| id == host)
                && reg.namespace_version(namespace) == version
                && version != u64::MAX
                && !reg.namespace_inflight(namespace)
            {
                reg.unpin(namespace);
            }
        }
        st.save_after_host().await;
    }
}

fn require_named_memory(host: &HostRec, down_after: chrono::Duration) -> Result<(), Refusal> {
    require_memory_profile(host, down_after, "init-ready-v1")
        .or_else(|_| require_memory_profile(host, down_after, "service-ready-v1"))
}
pub(super) fn require_memory_profile(
    host: &HostRec,
    down_after: chrono::Duration,
    profile: &str,
) -> Result<(), Refusal> {
    if !host.named_memory_fork_v1
        || !host.named_memory_profiles.iter().any(|p| p == profile)
        || host.state != "ready"
        || Utc::now() - host.last_seen >= down_after
    {
        return Err(err(
            StatusCode::CONFLICT,
            "capability_unsupported",
            "source host has no fresh named-memory capability",
        ));
    }
    Ok(())
}

async fn named_memory_size(
    st: &Arc<AppState>,
    fork: &api::ForkSpec,
    exact: Option<&crate::enrollment_dispatch::Exact>,
) -> Result<(api::Size, String, String), Refusal> {
    let host = st
        .reg
        .lock()
        .unwrap()
        .host_of_machine(&fork.machine_id)
        .cloned()
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                "named memory source host is unavailable",
            )
        })?;
    require_named_memory(&host, st.policy.down_after)?;
    let response = source_read(
        st,
        &host,
        &format!("/v1/machines/{}/snapshots", fork.machine_id),
        exact,
    )
    .await;
    let (parts, bytes) = read(response).await;
    if !parts.status.is_success() {
        return Err(err(
            parts.status,
            "invalid",
            "source snapshot listing failed",
        ));
    }
    let snapshots: Vec<api::Snapshot> = serde_json::from_slice(&bytes).map_err(|_| {
        err(
            StatusCode::BAD_GATEWAY,
            "host_unreachable",
            "invalid source snapshot listing",
        )
    })?;
    let selector = fork.snapshot.as_deref().unwrap_or("");
    let snapshot = snapshots
        .into_iter()
        .find(|s| s.id == selector || s.name.as_deref() == Some(selector))
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                "named memory snapshot not found",
            )
        })?;
    if !matches!(
        snapshot.clone_profile.as_deref(),
        Some("init-ready-v1" | "service-ready-v1")
    ) || !snapshot.memory
        || snapshot.source_host.as_deref().is_none_or(str::is_empty)
    {
        return Err(err(
            StatusCode::CONFLICT,
            "capability_unsupported",
            "snapshot is not a compatible source-host memory template",
        ));
    }
    let profile = snapshot.clone_profile.expect("validated template profile");
    require_memory_profile(&host, st.policy.down_after, &profile)?;
    let size = snapshot.clone_size.ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "template has no immutable size",
        )
    })?;
    Ok((size, snapshot.id, profile))
}

pub(super) async fn check_sandbox_selector(
    st: &Arc<AppState>,
    seed: &api::SandboxSeed,
    size: api::Size,
) -> Result<String, Refusal> {
    check_selector(st, seed, size, None).await
}

async fn source_read(
    st: &AppState,
    host: &HostRec,
    path: &str,
    exact: Option<&crate::enrollment_dispatch::Exact>,
) -> Response {
    match exact {
        Some(exact) => {
            exact
                .send(st, host, Method::GET, path, &HeaderMap::new(), Bytes::new())
                .await
        }
        None => forward(st, host, Method::GET, path, &HeaderMap::new(), Bytes::new()).await,
    }
}

async fn check_selector(
    st: &Arc<AppState>,
    seed: &api::SandboxSeed,
    size: api::Size,
    exact: Option<&crate::enrollment_dispatch::Exact>,
) -> Result<String, Refusal> {
    let host = st
        .reg
        .lock()
        .unwrap()
        .host_of_machine(&seed.machine_id)
        .cloned()
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                "sandbox source host unavailable",
            )
        })?;
    require_memory_profile(&host, st.policy.down_after, "sandbox-ready-v1")?;
    // Asked at once: each read of a distant host costs a round trip. A listing that fails is
    // answered without waiting for the status.
    let listing = format!("/v1/machines/{}/snapshots", seed.machine_id);
    let (snapshots, (status_parts, status_bytes)) = tokio::try_join!(
        async {
            let (parts, bytes) = read(source_read(st, &host, &listing, exact).await).await;
            if !parts.status.is_success() {
                return Err(err(
                    parts.status,
                    "invalid",
                    "sandbox snapshot listing failed",
                ));
            }
            serde_json::from_slice::<Vec<api::Snapshot>>(&bytes).map_err(|_| {
                err(
                    StatusCode::BAD_GATEWAY,
                    "host_unreachable",
                    "invalid sandbox snapshot listing",
                )
            })
        },
        async { Ok(read(source_read(st, &host, "/v1/status", exact).await).await) },
    )?;
    // Snapshot provenance uses the daemon's intrinsic identity, while routing uses the
    // operator-assigned fleet identity. Both come from the same authenticated, pinned host.
    let daemon = status_parts
        .status
        .is_success()
        .then(|| serde_json::from_slice::<api::Status>(&status_bytes).ok())
        .flatten()
        .filter(|s| !s.host_id.is_empty())
        .ok_or_else(|| {
            err(
                StatusCode::BAD_GATEWAY,
                "host_unreachable",
                "sandbox source daemon identity unavailable",
            )
        })?;
    crate::move_fence::latch_host_custody(st, &host, daemon.stopped_move_custody).await;
    let valid = snapshots.iter().any(|s| {
        s.id == seed.snapshot
            && s.clone_generation.as_deref() == Some(&seed.generation)
            && s.clone_profile.as_deref() == Some("sandbox-ready-v1")
            && s.memory
            && s.clone_size
                .is_some_and(|source| source.matches_sandbox_resources(&size))
            && s.source_host.as_deref() == Some(&daemon.host_id)
    });
    if !valid {
        return Err(err(
            StatusCode::CONFLICT,
            "capability_unsupported",
            "sandbox snapshot generation/profile/size/source-host mismatch",
        ));
    }
    Ok(host.id)
}

/// A policy fork takes no enrollment host and no placement admission, on a fleet that places
/// policy forks (ADR 0176).
fn refuse_policy_fork_shape(
    st: &AppState,
    headers: &HeaderMap,
    exact: bool,
) -> Result<(), Refusal> {
    if !st.cfg.placement.policy_forks {
        return Err(err(
            StatusCode::CONFLICT,
            "capability_unsupported",
            "this fleet does not place policy forks (placement.policy_forks)",
        ));
    }
    if exact || crate::sandbox_admissions::header_id(headers)?.is_some() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "a policy fork goes to its source's host: no enrollment host or placement admission",
        ));
    }
    Ok(())
}
