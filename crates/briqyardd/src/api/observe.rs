//! Status, metrics and what the daemon reports about its machines.

use super::*;

pub(super) async fn openapi(State(st): S) -> Response {
    ([(header::CONTENT_TYPE, "application/yaml")], st.openapi).into_response()
}

pub(super) async fn metrics(State(st): S) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        st.mgr.metrics(),
    )
        .into_response()
}

pub(super) async fn status(State(st): S) -> Json<api::Status> {
    let (used, running, machines, counted) = st.mgr.counted_usage();
    Json(api::Status {
        prepared_upgrade_v1: false,
        observation: st
            .mgr
            .recovery_fault()
            .is_none()
            .then(|| st.mgr.runtime_observation()),
        memory_policy: Some(api::MemoryPolicy::CURRENT),
        egress_siblings_v1: true,
        gateway_policy_v1: true,
        gateway_generation_v1: true,
        policy_fork_v1: st.mgr.policy_fork_v1(),
        stopped_move_reader_v1: st.mgr.recovery_fault().is_none()
            && st.mgr.started().at != api::DaemonStart::default().at,
        stopped_move_custody: st.mgr.stopped_move_custody_report(),
        stopped_move_address_holds: st.mgr.stopped_move_address_holds_report(),
        quota_version_v1: true,
        volume_lineage_v1: st.mgr.volume_lineage_v1(),
        named_memory_fork_v1: !st.mgr.named_memory_profiles().is_empty(),
        named_memory_profiles: st.mgr.named_memory_profiles(),
        warm_pool_profiles: st.mgr.warm_pool_profiles(),
        runtime_classes: st.mgr.runtime_classes(),
        version: briqyard_version::VERSION.into(),
        host_id: st.mgr.host_id().into(),
        capacity: st.mgr.capacity(),
        used,
        counted: Some(counted),
        machines,
        running,
        disk_free_mb: st.mgr.disk_free_mb().await,
        boots_at_once: Some(st.mgr.boots_at_once()),
        boot_queue: Some(st.mgr.boot_queue()),
        cpu: st.mgr.cpu(),
        tls_fingerprint: st.tls_fingerprint.clone(),
        conditions: st.mgr.conditions(),
        started: Some(st.mgr.started()),
        vmm_version: st.mgr.vmm_version(),
        regions: Vec::new(),
    })
}

pub(super) async fn stats(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Json<api::MachineStats>, AppError> {
    Ok(Json(st.mgr.stats(&id).await?))
}

/// The running machines' use over the tick's last window (ADR 0021).
pub(super) async fn top(State(st): S, Query(q): Query<ListQuery>) -> Json<Vec<api::TopMachine>> {
    Json(st.mgr.top(q.namespace.as_deref()))
}

/// All egress signals still raised at one atomic event-log cut (ADR 0161).
pub(super) async fn egress_signals(State(st): S) -> Result<Json<api::EgressSignals>, AppError> {
    st.mgr
        .events()
        .egress_signals()
        .map(Json)
        .ok_or_else(|| AppError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "egress_snapshot_unavailable",
            error: "daemon start has not committed its event-log reset".into(),
            machine: None,
            oldest: None,
            quota: None,
            retry_after: None,
            host_memory_refused: false,
        })
}

#[derive(Deserialize)]
pub(super) struct UsageQuery {
    pub(super) from: Option<String>,
    pub(super) to: Option<String>,
    #[serde(alias = "tenant")]
    pub(super) namespace: Option<String>,
}

/// The usage buckets of a range of hours (ADR 0017).
pub(super) async fn usage(
    State(st): S,
    Query(q): Query<UsageQuery>,
) -> Result<Json<Vec<api::UsageBucket>>, AppError> {
    let (from, to) =
        crate::usage::range(q.from.as_deref(), q.to.as_deref()).map_err(MError::Invalid)?;
    Ok(Json(st.mgr.usage_buckets(from, to, q.namespace).await?))
}

#[derive(Deserialize)]
pub(super) struct EventsQuery {
    since: Option<String>,
    #[serde(alias = "tenant")]
    namespace: Option<String>,
    machine: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    /// A comma-separated list of reasons: any of them.
    reason: Option<String>,
    /// The fleet's: a daemon is one host, and says so rather than ignore it.
    host: Option<String>,
    limit: Option<usize>,
    #[serde(default)]
    watch: bool,
}

/// The query's cursor and filter, checked: a seq (absent is 0), ids, a type.
fn events_query(q: EventsQuery) -> Result<(u64, Filter), MError> {
    let since = match q.since.as_deref() {
        None | Some("") => 0,
        Some(s) => s
            .parse()
            .map_err(|_| MError::Invalid(format!("since {s:?}: want a seq, a page's `next`")))?,
    };
    if q.host.is_some() {
        return Err(MError::Invalid(
            "host= is a fleet parameter: this daemon is one host, read it directly".into(),
        ));
    }
    for id in [&q.namespace, &q.machine].into_iter().flatten() {
        if !api::valid_id(id) {
            return Err(MError::Invalid(format!("{id:?} is not an id")));
        }
    }
    if let Some(k) = &q.kind {
        if k != api::event::NORMAL && k != api::event::WARNING {
            return Err(MError::Invalid(format!(
                "type {k:?}: want \"normal\" or \"warning\""
            )));
        }
    }
    let mut reasons = Vec::new();
    for r in q.reason.iter().flat_map(|l| l.split(',')) {
        let r = r.trim();
        if r.is_empty() {
            continue;
        }
        if !api::reason::ALL.contains(&r) {
            return Err(MError::Invalid(format!(
                "reason {r:?}: want a comma-separated list of the reasons of ADR 0019"
            )));
        }
        reasons.push(r.to_owned());
    }
    let f = Filter {
        namespace: q.namespace,
        machine: q.machine,
        kind: q.kind,
        reasons,
    };
    Ok((since, f))
}

/// Events after a cursor (ADR 0019); with `watch=true`, those and each new one, kept open as
/// NDJSON.
/// Every answer, an error's too, names the log: a 410 `gone` is where a reader that holds a
/// cursor needs to see whether it is another log's.
pub(super) async fn events(State(st): S, Query(q): Query<EventsQuery>) -> Response {
    let mut resp = match events_answer(&st, q).await {
        Ok(resp) => resp,
        Err(refused) => refused.into_response(),
    };
    if let Ok(v) = HeaderValue::from_str(st.mgr.events().log_id()) {
        resp.headers_mut().insert(api::LOG_HEADER, v);
    }
    resp
}

async fn events_answer(st: &AppState, q: EventsQuery) -> Result<Response, AppError> {
    let (watch, limit) = (q.watch, api::events_limit(q.limit));
    let (since, f) = events_query(q)?;
    if !watch {
        return Ok(Json(st.mgr.events_page(since, f, limit).await?).into_response());
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(16);
    st.mgr
        .events()
        .watch(since, f, tx)
        .await
        .map_err(crate::machine::gone)?;
    Ok(ndjson(rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(q: &str) -> Result<(u64, Filter), MError> {
        let uri: axum::http::Uri = format!("/v1/events?{q}").parse().unwrap();
        events_query(Query::<EventsQuery>::try_from_uri(&uri).unwrap().0)
    }

    #[test]
    fn reason_is_a_comma_list_of_the_reasons_there_are() {
        assert!(query("").unwrap().1.reasons.is_empty());
        assert!(query("reason=").unwrap().1.reasons.is_empty());
        assert_eq!(
            query("reason=quota_exceeded").unwrap().1.reasons,
            ["quota_exceeded"]
        );
        let (since, f) = query("since=5&reason=started,%20stopped,&type=normal").unwrap();
        assert_eq!(
            (since, f.reasons, f.kind.as_deref()),
            (5, vec!["started".into(), "stopped".into()], Some("normal"))
        );
        // A reason this daemon does not have is refused, so a reader asking an older host for a
        // newer reason learns it instead of getting every event.
        let e = query("reason=started,nonsense").unwrap_err();
        assert!(matches!(e, MError::Invalid(_)), "{e:?}");
        assert!(e.to_string().contains(r#""nonsense""#), "{e}");
    }

    #[test]
    fn host_is_the_fleets_and_a_daemon_refuses_it() {
        let e = query("host=h1").unwrap_err();
        assert!(matches!(e, MError::Invalid(_)), "{e:?}");
        assert!(e.to_string().contains("fleet parameter"), "{e}");
        assert!(query("host=").is_err());
    }

    async fn read(state: &Arc<AppState>, q: &str) -> Response {
        let uri: axum::http::Uri = format!("/v1/events?{q}").parse().unwrap();
        events(
            State(state.clone()),
            Query::<EventsQuery>::try_from_uri(&uri).unwrap(),
        )
        .await
    }

    async fn state() -> (Arc<AppState>, Box<dyn std::any::Any>) {
        let (mgr, kept) = crate::machine::tests::kept_manager().await;
        let st = AppState {
            mgr,
            token: String::new(),
            metrics_token: String::new(),
            loopback: true,
            openapi: "",
            tls_fingerprint: String::new(),
        };
        (Arc::new(st), kept)
    }

    #[tokio::test]
    async fn every_events_answer_names_the_log_it_came_from() {
        use crate::events::Ev;
        let (st, _kept) = state().await;
        let log = st.mgr.events().log_id().to_owned();
        st.mgr.events().emit(Ev::normal(api::reason::CREATED, "a"));
        // A page, a filtered one, one that keeps nothing, and a watch.
        for q in [
            "",
            "reason=created",
            "reason=destroyed",
            "since=0&limit=1",
            "watch=true",
            "watch=true&reason=created",
        ] {
            let resp = read(&st, q).await;
            assert_eq!(resp.status(), StatusCode::OK, "{q}");
            assert_eq!(
                resp.headers()
                    .get(api::LOG_HEADER)
                    .and_then(|v| v.to_str().ok()),
                Some(log.as_str()),
                "{q}"
            );
        }
        // An error names it too: a 410 is where a reader holding a cursor must see whether the
        // log is another one.
        for (q, status) in [
            ("since=999", StatusCode::GONE),
            ("watch=true&since=999", StatusCode::GONE),
            ("host=h1", StatusCode::BAD_REQUEST),
            ("reason=nonsense", StatusCode::BAD_REQUEST),
        ] {
            let resp = read(&st, q).await;
            assert_eq!(resp.status(), status, "{q}");
            assert_eq!(
                resp.headers()
                    .get(api::LOG_HEADER)
                    .and_then(|v| v.to_str().ok()),
                Some(log.as_str()),
                "{q}"
            );
        }
    }

    #[tokio::test]
    async fn a_watch_applies_the_reason_filter_to_its_backlog_and_to_what_follows() {
        use crate::events::Ev;
        use futures::StreamExt;
        let (st, _kept) = state().await;
        let ev = st.mgr.events().clone();
        ev.emit(Ev::normal(api::reason::CREATED, "before"));
        ev.emit(Ev::normal(api::reason::STOPPED, "backlog"));
        let resp = read(&st, "watch=true&reason=stopped,destroyed").await;
        ev.emit(Ev::normal(api::reason::STARTED, "skipped"));
        ev.emit(Ev::normal(api::reason::STOPPED, "live"));
        let mut lines = resp.into_body().into_data_stream();
        let mut got = Vec::new();
        while got.len() < 2 {
            let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), lines.next())
                .await
                .expect("a line in time")
                .expect("the watch is open")
                .unwrap();
            for line in String::from_utf8(chunk.to_vec()).unwrap().lines() {
                let e: serde_json::Value = serde_json::from_str(line).unwrap();
                if e.get("seq").is_some() {
                    got.push((
                        e["reason"].as_str().unwrap().to_owned(),
                        e["message"].as_str().unwrap().to_owned(),
                    ));
                }
            }
        }
        assert_eq!(
            got,
            [
                ("stopped".to_owned(), "backlog".to_owned()),
                ("stopped".to_owned(), "live".to_owned())
            ]
        );
    }
}
