//! A stub daemon: answers the few routes the fleet asks and records what was asked.

use super::*;

/// What a stub daemon hands out, like the fleet's capacity figure for it.
pub(super) const DAEMON_MEMORY_MB: u32 = 64_000;

pub(super) struct Daemon {
    pub(super) id: String,
    pub(super) token: String,
    pub(super) calls: Mutex<Vec<String>>,
    /// Holds a snapshot listing: the first told when it arrives, the second lets it answer.
    pub(super) snapshots_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// Answers a snapshot listing with this status and no list.
    pub(super) snapshots_refusal: Mutex<Option<StatusCode>>,
    pub(super) machines: Mutex<Vec<api::Machine>>,
    pub(super) endpoints: Mutex<Vec<api::Endpoint>>,
    /// Namespaces' gateways: the namespace and the memory it takes.
    pub(super) gateways: Mutex<Vec<(String, u32)>>,
    pub(super) next: AtomicUsize,
    /// A namespace the daemon refuses to delete (answers 409), to test a failed forward.
    pub(super) keep_namespace: String,
    /// When set, the machine list answers this status and body instead of the machines.
    pub(super) list_answer: Mutex<Option<(StatusCode, String)>>,
    pub(super) stopped_move_custody: Mutex<Option<bool>>,
    pub(super) lineage_answer: Mutex<Option<(StatusCode, String)>>,
    /// Its event log, and the `If-Match` of each request that had one.
    pub(super) events: Mutex<Vec<api::Event>>,
    pub(super) if_match: Mutex<Vec<String>>,
    /// Exact flattened PATCH bodies received over HTTP; no runtime behavior is simulated.
    pub(super) patches: Mutex<Vec<(String, serde_json::Value)>>,
    /// The open watch's sender: a test sends its live lines.
    pub(super) watcher: Mutex<Option<tokio::sync::mpsc::Sender<String>>>,
    /// Its certificate's, when it serves TLS.
    pub(super) tls_fingerprint: String,
    /// What its status reports (ADR 0021).
    pub(super) conditions: Mutex<Vec<api::Condition>>,
    /// Namespaces' quotas (ADR 0025).
    pub(super) quotas: Mutex<Vec<(String, api::Quota)>>,
    /// Run by a create before it answers: a test's look at the fleet mid-forward.
    pub(super) on_delete_namespace: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub(super) create_finished: Mutex<Option<Arc<tokio::sync::Notify>>>,
    pub(super) move_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    pub(super) move_finished: Mutex<Option<Arc<tokio::sync::Notify>>>,
    pub(super) create_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// Holds a create's answer after its machine is made and counted, as a daemon that records
    /// a machine before it answers (ADR 0048): the first told when it is, the second lets it go.
    pub(super) answer_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    pub(super) on_create: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// The count tokens of the creates and gateway puts it made, as its status lists them, and
    /// how many reports it has given (ADR 0214).
    pub(super) counted: Mutex<Vec<String>>,
    pub(super) reports: AtomicUsize,
    /// The egress signals its status read says are raised.
    pub(super) raised: Mutex<Vec<api::RaisedEgressSignal>>,
    pub(super) creates: Mutex<Vec<api::CreateMachineRequest>>,
    pub(super) egress_siblings: std::sync::atomic::AtomicBool,
    pub(super) gateway_policy: std::sync::atomic::AtomicBool,
    pub(super) gateway_generation: std::sync::atomic::AtomicBool,
    /// The gateway's ordered route is missing though the status says it is served.
    pub(super) gateway_at_rolled_back: std::sync::atomic::AtomicBool,
    /// Every ordered gateway put the daemon took: its namespace and generation.
    pub(super) gateway_puts: Mutex<Vec<(String, u64)>>,
    pub(super) policy_fork: std::sync::atomic::AtomicBool,
    /// Whether its status says it takes `If-Match` on a quota `PUT` (ADR 0161).
    pub(super) quota_version: std::sync::atomic::AtomicBool,
    /// A host rolled back to before versions after its status was read: its plain quota
    /// `PUT` ignores `If-Match` and writes, and it has no route to write at a version.
    pub(super) quota_rolled_back: std::sync::atomic::AtomicBool,
    /// What a rolled-back host's unknown route answers when it is not a bare 404: a content
    /// type and a body.
    pub(super) quota_route_says: Mutex<Option<(&'static str, &'static str)>>,
    /// Whether its route of a version answers a 307 to the plain route.
    pub(super) quota_redirects: std::sync::atomic::AtomicBool,
    /// An answer its quota PUT gives before it looks at the request: a status and an error code.
    pub(super) quota_refusal: Mutex<Option<(StatusCode, &'static str)>>,
    pub(super) sandbox_lookup: Mutex<Option<(StatusCode, serde_json::Value)>>,
    pub(super) sandbox_lookup_redirect: Mutex<Option<String>>,
    /// What a create answers instead of making a machine.
    pub(super) create_answer: Mutex<Option<(StatusCode, serde_json::Value)>>,
    pub(super) sandbox_lookups: Mutex<Vec<api::SandboxRequestLookup>>,
    pub(super) snapshots: Mutex<Vec<api::Snapshot>>,
    /// Override discovery GET while preserving the machine and its other lifecycle routes.
    pub(super) machine_get_reply: Mutex<Option<(StatusCode, serde_json::Value)>>,
    pub(super) status_body_failure: std::sync::atomic::AtomicBool,
    pub(super) status_reply: Mutex<Option<(StatusCode, serde_json::Value)>>,
    pub(super) status_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    pub(super) namespaces_failure: std::sync::atomic::AtomicBool,
    /// The runtime classes its status lists besides `default`.
    pub(super) runtime_classes: Mutex<Vec<api::RuntimeClassInfo>>,
    pub(super) backup_records: Mutex<Vec<serde_json::Value>>,
    /// The `boots_at_once` and `boot_queue` its status reports (ADR 0129); none: neither.
    pub(super) boot_figures: Mutex<Option<(u32, u32)>>,
    /// The CPU figures its status reports (ADR 0216); none, as an older daemon.
    pub(super) cpu: Mutex<Option<api::HostCpu>>,
}

impl Daemon {
    pub(super) fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub(super) fn machine(&self, namespace: &str, name: &str, memory_mb: u32) -> api::Machine {
        let n = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let now = Utc::now();
        api::Machine {
            id: format!("m_{}_{n}", self.id),
            namespace: namespace.into(),
            name: name.into(),
            image: "nginx".into(),
            state: api::state::RUNNING.into(),
            ip: format!("10.1.0.{n}"),
            hostname: format!("{name}.internal"),
            size: api::Size {
                vcpus: 1,
                memory_mb,
                cpu_millis: None,
            },
            sleep: "30m".into(),
            created_at: now,
            updated_at: now,
            ..Default::default()
        }
    }

    /// Adds a machine as if it had been created on this daemon.
    pub(super) fn add(&self, namespace: &str, name: &str, memory_mb: u32) -> api::Machine {
        let m = self.machine(namespace, name, memory_mb);
        self.machines.lock().unwrap().push(m.clone());
        m
    }

    /// Adds an endpoint as if it had been opened on this daemon.
    pub(super) fn add_endpoint(&self, machine_id: &str) -> api::Endpoint {
        let n = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let e = api::Endpoint {
            id: format!("ep_{}_{n}", self.id),
            machine_id: machine_id.into(),
            port: 80,
            protocol: "tcp".into(),
            host_port: Some(30000 + n as u16),
            host: String::new(),
            address: format!("127.0.0.1:{}", 30000 + n),
            created_at: Utc::now(),
        };
        self.endpoints.lock().unwrap().push(e.clone());
        e
    }

    /// Logs an event at `at` (seconds past 14:00), about a machine of a namespace.
    pub(super) fn log(&self, at: u32, namespace: &str, reason: &str) -> api::Event {
        let mut evs = self.events.lock().unwrap();
        let e = api::Event {
            seq: evs.len() as u64 + 1,
            at: Utc.with_ymd_and_hms(2026, 10, 20, 14, 0, 0).unwrap()
                + Duration::seconds(at as i64),
            kind: api::event::NORMAL.into(),
            reason: reason.into(),
            message: String::new(),
            machine_id: format!("m_{}_{}", self.id, evs.len() + 1),
            namespace: namespace.into(),
            host: String::new(),
            data: None,
            count: 1,
            first_at: None,
        };
        evs.push(e.clone());
        e
    }

    pub(super) fn used_mb(&self) -> u32 {
        self.machines
            .lock()
            .unwrap()
            .iter()
            .map(|m| m.size.memory_mb)
            .sum()
    }
}

/// A daemon on loopback: its URL and the stub behind it.
pub(super) struct Running {
    pub(super) url: String,
    pub(super) stub: Arc<Daemon>,
}

pub(super) async fn start_daemon(id: &str, token: &str) -> Running {
    start_daemon_on(id, token, None).await
}

/// A stub daemon serving TLS with `cert` when given, as a daemon off loopback does.
pub(super) async fn start_daemon_on(
    id: &str,
    token: &str,
    cert: Option<&rcgen::CertifiedKey>,
) -> Running {
    let stub = Arc::new(Daemon {
        id: id.into(),
        token: token.into(),
        calls: Mutex::new(vec![]),
        snapshots_gate: Mutex::new(None),
        snapshots_refusal: Mutex::new(None),
        machines: Mutex::new(vec![]),
        endpoints: Mutex::new(vec![]),
        gateways: Mutex::new(vec![]),
        next: AtomicUsize::new(0),
        keep_namespace: "kept".into(),
        list_answer: Mutex::new(None),
        stopped_move_custody: Mutex::new(None),
        lineage_answer: Mutex::new(None),
        events: Mutex::new(vec![]),
        if_match: Mutex::new(vec![]),
        patches: Mutex::new(vec![]),
        watcher: Mutex::new(None),
        tls_fingerprint: cert
            .map(|c| api::tls::fingerprint(c.cert.der()))
            .unwrap_or_default(),
        conditions: Mutex::new(vec![]),
        quotas: Mutex::new(vec![]),
        on_delete_namespace: Mutex::new(None),
        create_finished: Mutex::new(None),
        move_gate: Mutex::new(None),
        move_finished: Mutex::new(None),
        create_gate: Mutex::new(None),
        answer_gate: Mutex::new(None),
        counted: Mutex::new(vec![]),
        reports: AtomicUsize::new(0),
        on_create: Mutex::new(None),
        raised: Mutex::new(vec![]),
        creates: Mutex::new(vec![]),
        egress_siblings: std::sync::atomic::AtomicBool::new(true),
        gateway_policy: std::sync::atomic::AtomicBool::new(true),
        gateway_generation: std::sync::atomic::AtomicBool::new(true),
        gateway_at_rolled_back: std::sync::atomic::AtomicBool::new(false),
        gateway_puts: Mutex::new(vec![]),
        policy_fork: std::sync::atomic::AtomicBool::new(true),
        quota_version: std::sync::atomic::AtomicBool::new(true),
        quota_rolled_back: std::sync::atomic::AtomicBool::new(false),
        quota_route_says: Mutex::new(None),
        quota_redirects: std::sync::atomic::AtomicBool::new(false),
        quota_refusal: Mutex::new(None),
        sandbox_lookup: Mutex::new(None),
        sandbox_lookup_redirect: Mutex::new(None),
        create_answer: Mutex::new(None),
        sandbox_lookups: Mutex::new(vec![]),
        snapshots: Mutex::new(vec![]),
        machine_get_reply: Mutex::new(None),
        status_reply: Mutex::new(None),
        status_gate: Mutex::new(None),
        namespaces_failure: std::sync::atomic::AtomicBool::new(false),
        runtime_classes: Mutex::new(vec![]),
        status_body_failure: std::sync::atomic::AtomicBool::new(false),
        backup_records: Mutex::new(vec![]),
        boot_figures: Mutex::new(None),
        cpu: Mutex::new(None),
    });
    type D = State<Arc<Daemon>>;
    async fn status(State(d): D) -> Response {
        let gate = d.status_gate.lock().unwrap().take();
        if let Some((started, release)) = gate {
            started.notify_one();
            if tokio::time::timeout(std::time::Duration::from_secs(5), release.notified())
                .await
                .is_err()
            {
                return StatusCode::GATEWAY_TIMEOUT.into_response();
            }
        }
        if d.status_body_failure.load(Ordering::SeqCst) {
            return Response::new(Body::from_stream(futures::stream::once(async {
                Err::<Bytes, _>(std::io::Error::other("status body interrupted"))
            })));
        }
        if let Some((status, body)) = d.status_reply.lock().unwrap().clone() {
            return (status, Json(body)).into_response();
        }
        let figures = *d.boot_figures.lock().unwrap();
        let ms = d.machines.lock().unwrap();
        Json(api::Status {
            cpu: *d.cpu.lock().unwrap(),
            prepared_upgrade_v1: false,
            stopped_move_reader_v1: false,
            stopped_move_custody: *d.stopped_move_custody.lock().unwrap(),
            stopped_move_address_holds: None,
            observation: None,
            memory_policy: None,
            egress_siblings_v1: d.egress_siblings.load(Ordering::SeqCst),
            gateway_policy_v1: d.gateway_policy.load(Ordering::SeqCst),
            gateway_generation_v1: d.gateway_generation.load(Ordering::SeqCst),
            policy_fork_v1: d.policy_fork.load(Ordering::SeqCst),
            quota_version_v1: d.quota_version.load(Ordering::SeqCst),
            named_memory_fork_v1: false,
            volume_lineage_v1: false,
            named_memory_profiles: Vec::new(),
            warm_pool_profiles: Vec::new(),
            runtime_classes: d.runtime_classes.lock().unwrap().clone(),
            version: "0.1-stub".into(),
            host_id: d.id.clone(),
            capacity: api::Capacity {
                memory_mb: DAEMON_MEMORY_MB,
                vcpus: 32,
                cpu_millis: Some(32_000),
            },
            used: api::Capacity {
                memory_mb: ms.iter().map(|m| m.size.memory_mb).sum(),
                vcpus: ms.len() as u32,
                cpu_millis: Some(ms.iter().map(|m| m.size.cpu_millis()).sum()),
            },
            counted: Some(api::Counted {
                epoch: d.id.clone(),
                since: Default::default(),
                seq: d.reports.fetch_add(1, Ordering::SeqCst) as u64 + 1,
                tokens: d.counted.lock().unwrap().clone(),
            }),
            machines: ms.len(),
            running: ms.len(),
            disk_free_mb: Some(100_000),
            boots_at_once: figures.map(|(n, _)| n),
            boot_queue: figures.map(|(_, q)| q),
            tls_fingerprint: d.tls_fingerprint.clone(),
            conditions: d.conditions.lock().unwrap().clone(),
            started: Default::default(),
            vmm_version: String::new(),
            regions: Vec::new(),
        })
        .into_response()
    }
    async fn namespaces(State(d): D) -> Response {
        if d.namespaces_failure.load(Ordering::SeqCst) {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!([]))).into_response();
        }
        let mut ids: Vec<String> = {
            let ms = d.machines.lock().unwrap();
            ms.iter().map(|m| m.namespace.clone()).collect()
        };
        ids.sort();
        ids.dedup();
        Json(
            ids.iter()
                .filter_map(|id| namespace_of(&d, id))
                .collect::<Vec<_>>(),
        )
        .into_response()
    }
    fn namespace_of(d: &Daemon, id: &str) -> Option<api::Namespace> {
        let machines = d.machines.lock().unwrap();
        let gateway = d.gateways.lock().unwrap().iter().any(|(t, _)| t == id);
        let n = machines.iter().filter(|m| m.namespace == id).count();
        // A subnet of the daemon's own, so a listing says which host answered.
        let net = d.id.trim_start_matches('d');
        (gateway || n > 0).then(|| api::Namespace {
            id: id.into(),
            subnet: format!("10.{net}.0.0/24"),
            router: format!("10.{net}.0.1"),
            machines: n,
            created_at: Utc::now(),
            host: String::new(),
            region: String::new(),
            host_state: String::new(),
            gateway: gateway.then(|| api::GatewayView {
                state: api::state::CREATED.into(),
                ip: "10.1.0.2".into(),
                port: 3128,
                machine_id: format!("m_{}_gw", d.id),
                error: String::new(),
                policy: None,
                generation: None,
            }),
        })
    }
    async fn get_namespace(State(d): D, Path(id): Path<String>) -> Response {
        match namespace_of(&d, &id) {
            Some(t) => Json(t).into_response(),
            None => err(StatusCode::NOT_FOUND, "not_found", "namespace not found").into_response(),
        }
    }
    /// Like the daemon: a gateway that does not fit in what the host has left is refused.
    async fn set_gateway(
        State(d): D,
        Path(id): Path<String>,
        headers: HeaderMap,
        Json(spec): Json<api::GatewaySpec>,
    ) -> Response {
        let need = spec.size().memory_mb;
        if d.used_mb() + need > DAEMON_MEMORY_MB {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "capacity",
                "the host has no room",
            )
            .into_response();
        }
        d.gateways.lock().unwrap().push((id.clone(), need));
        count(&d, &headers);
        Json(namespace_of(&d, &id).unwrap()).into_response()
    }
    /// The route an ordered put goes by: a rolled-back host has none, an unknown route.
    async fn set_gateway_at(
        State(d): D,
        Path((id, generation)): Path<(String, u64)>,
        headers: HeaderMap,
        Json(spec): Json<api::GatewaySpec>,
    ) -> Response {
        if d.gateway_at_rolled_back.load(Ordering::SeqCst) {
            return StatusCode::NOT_FOUND.into_response();
        }
        d.gateway_puts
            .lock()
            .unwrap()
            .push((id.clone(), generation));
        set_gateway(State(d), Path(id), headers, Json(spec)).await
    }
    async fn delete_gateway(State(d): D, Path(id): Path<String>) -> Response {
        if id == d.keep_namespace {
            return err(StatusCode::CONFLICT, "gateway_in_use", "in use").into_response();
        }
        d.gateways.lock().unwrap().retain(|(t, _)| *t != id);
        StatusCode::NO_CONTENT.into_response()
    }
    async fn delete_namespace(State(d): D, Path(id): Path<String>) -> Response {
        if let Some(callback) = d.on_delete_namespace.lock().unwrap().as_ref() {
            callback();
        }
        if id == d.keep_namespace {
            return err(StatusCode::CONFLICT, "busy", "namespace has machines").into_response();
        }
        d.machines.lock().unwrap().retain(|m| m.namespace != id);
        StatusCode::NO_CONTENT.into_response()
    }
    /// Like the daemon: a namespace's or every machine, those every `label` selects.
    async fn list(State(d): D, uri: Uri) -> Response {
        if let Some((status, body)) = d.list_answer.lock().unwrap().clone() {
            return (status, body).into_response();
        }
        let url = reqwest::Url::parse(&format!("http://stub{uri}")).unwrap();
        let mut namespace = None;
        let mut labels = vec![];
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "namespace" => namespace = Some(v.into_owned()),
                "label" => match api::Label::parse(&v) {
                    Ok(l) => labels.push(l),
                    Err(e) => return err(StatusCode::BAD_REQUEST, "invalid", e).into_response(),
                },
                _ => {}
            }
        }
        let ms = d.machines.lock().unwrap();
        Json::<Vec<api::Machine>>(
            ms.iter()
                .filter(|m| {
                    namespace
                        .as_deref()
                        .map(|t| t == m.namespace)
                        .unwrap_or(true)
                })
                .filter(|m| labels.iter().all(|l| l.matches(&m.metadata)))
                .cloned()
                .collect(),
        )
        .into_response()
    }
    /// The daemon's rule, whole under one lock: a namespace's quota is at version 100 plus its
    /// writes; with `If-Match` the write lands on that version of a namespace that has one,
    /// else 404 (nothing made) or 409 with the quota as it is.
    async fn put_quota(State(d): D, Path(id): Path<String>, Json(q): Json<api::Quota>) -> Response {
        let refusal = *d.quota_refusal.lock().unwrap();
        if let Some((status, code)) = refusal {
            return err(status, code, "refused").into_response();
        }
        quota_write(d, id, q, None)
    }
    /// The route a conditional write goes by: a rolled-back host has none, an unknown route.
    async fn put_quota_at(
        State(d): D,
        Path((id, version)): Path<(String, String)>,
        Json(q): Json<api::Quota>,
    ) -> Response {
        if d.quota_redirects.load(Ordering::SeqCst) {
            return (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, format!("/v1/namespaces/{id}/quota"))],
            )
                .into_response();
        }
        if d.quota_rolled_back.load(Ordering::SeqCst) {
            let says = *d.quota_route_says.lock().unwrap();
            return match says {
                Some((content_type, body)) => (
                    StatusCode::NOT_FOUND,
                    [(header::CONTENT_TYPE, content_type)],
                    body,
                )
                    .into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            };
        }
        quota_write(d, id, q, Some(version))
    }
    fn quota_write(d: Arc<Daemon>, id: String, q: api::Quota, at: Option<String>) -> Response {
        let mut qs = d.quotas.lock().unwrap();
        let written = qs.iter().filter(|(t, _)| *t == id).count() as u64;
        if let Some(at) = at {
            if written == 0 {
                return err(StatusCode::NOT_FOUND, "not_found", "namespace not found")
                    .into_response();
            }
            if at != (100 + written).to_string() {
                let now = qs.iter().rev().find(|(t, _)| *t == id).map(|(_, q)| *q);
                let body = serde_json::to_value(api::ApiError {
                    error: "the quota moved".into(),
                    code: "conflict".into(),
                    request_id: String::new(),
                    machine: None,
                    oldest: None,
                    quota: Some(Box::new(api::NamespaceQuota {
                        namespace: id,
                        quota: now.unwrap_or_default(),
                        version: 100 + written,
                        ..Default::default()
                    })),
                })
                .unwrap();
                return (StatusCode::CONFLICT, Json(body)).into_response();
            }
        }
        qs.push((id.clone(), q));
        Json(api::NamespaceQuota {
            namespace: id,
            quota: q,
            used: Default::default(),
            version: 101 + written,
        })
        .into_response()
    }
    async fn get_quota(State(d): D, Path(id): Path<String>) -> Response {
        let qs = d.quotas.lock().unwrap();
        let written = qs.iter().filter(|(t, _)| *t == id).count() as u64;
        match qs.iter().rev().find(|(t, _)| *t == id) {
            Some((t, q)) => Json(api::NamespaceQuota {
                namespace: t.clone(),
                quota: *q,
                used: Default::default(),
                version: 100 + written,
            })
            .into_response(),
            None => err(StatusCode::NOT_FOUND, "not_found", "namespace not found").into_response(),
        }
    }
    /// A follow (ADR 0025): NDJSON kept open, what the test sends through `watcher`.
    async fn logs(State(d): D) -> Response {
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(16);
        *d.watcher.lock().unwrap() = Some(tx);
        let lines = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv()
                .await
                .map(|l| (Ok::<_, std::convert::Infallible>(l), rx))
        });
        (
            [(header::CONTENT_TYPE, "application/x-ndjson")],
            Body::from_stream(lines),
        )
            .into_response()
    }
    /// A session (ADR 0029) as the daemon serves one, reduced: its stdin back on stdout until
    /// stdin closes, then an exit of 7. A machine not running is refused before the upgrade.
    async fn exec_session(
        State(d): D,
        Path(id): Path<String>,
        ws: axum::extract::ws::WebSocketUpgrade,
    ) -> Response {
        use api::session::{channel, message, parse};
        use axum::extract::ws::Message;
        let running = d
            .machines
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.id == id && m.state == api::state::RUNNING);
        if !running {
            return err(
                StatusCode::CONFLICT,
                "not_running",
                "machine is not running: stopped",
            )
            .into_response();
        }
        ws.on_upgrade(|mut socket| async move {
            while let Some(Ok(Message::Binary(b))) = socket.recv().await {
                let reply = match parse(&b) {
                    Some((channel::STDIN, p)) => message(channel::STDOUT, p),
                    Some((channel::CLOSE, _)) => message(channel::EXIT, br#"{"exit_code":7}"#),
                    _ => continue,
                };
                let last = reply[0] == channel::EXIT;
                if socket.send(Message::Binary(reply)).await.is_err() || last {
                    break;
                }
            }
        })
    }
    async fn exec_stream_v1(ws: axum::extract::ws::WebSocketUpgrade) -> Response {
        ws.on_upgrade(|mut socket| async move {
            while let Some(Ok(message)) = socket.recv().await {
                if socket.send(message).await.is_err() {
                    break;
                }
            }
        })
    }
    /// Like the daemon: a bad name is refused, and a machine that does not fit in what the
    /// host has left.
    async fn create(
        State(d): D,
        headers: HeaderMap,
        Json(req): Json<api::CreateMachineRequest>,
    ) -> Response {
        // Model a dispatched daemon operation that can outlive the fleet HTTP handler.
        tokio::spawn(perform_create(d, headers, req)).await.unwrap()
    }
    fn count(d: &Daemon, headers: &HeaderMap) {
        if let Some(token) = headers.get(api::COUNT_TOKEN_HEADER) {
            d.counted
                .lock()
                .unwrap()
                .push(token.to_str().unwrap().into());
        }
    }
    async fn perform_create(
        d: Arc<Daemon>,
        headers: HeaderMap,
        req: api::CreateMachineRequest,
    ) -> Response {
        let gate = d.create_gate.lock().unwrap().clone();
        if let Some((entered, release)) = gate {
            entered.notify_one();
            release.notified().await;
        }
        d.creates.lock().unwrap().push(req.clone());
        if let Some((status, body)) = d.create_answer.lock().unwrap().clone() {
            return (status, Json(body)).into_response();
        }
        if !api::valid_name(&req.name) {
            return err(StatusCode::BAD_REQUEST, "invalid", "name").into_response();
        }
        if d.used_mb() + req.size.memory_mb > DAEMON_MEMORY_MB {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "capacity",
                "the host has no room",
            )
            .into_response();
        }
        if let Some(f) = d.on_create.lock().unwrap().as_ref() {
            f();
        }
        let m = d.add(&req.namespace, &req.name, req.size.memory_mb);
        count(&d, &headers);
        if let Some(done) = d.create_finished.lock().unwrap().as_ref() {
            done.notify_one();
        }
        let gate = d.answer_gate.lock().unwrap().clone();
        if let Some((recorded, release)) = gate {
            recorded.notify_one();
            release.notified().await;
        }
        (StatusCode::CREATED, Json(m)).into_response()
    }
    async fn get_machine(State(d): D, Path(id): Path<String>) -> Response {
        if let Some((status, body)) = d.machine_get_reply.lock().unwrap().clone() {
            return (status, Json(body)).into_response();
        }
        let ms = d.machines.lock().unwrap();
        match ms.iter().find(|m| m.id == id) {
            Some(m) => {
                let mut m = m.clone();
                m.endpoints = d
                    .endpoints
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|e| e.machine_id == id)
                    .cloned()
                    .collect();
                Json(m).into_response()
            }
            None => (
                StatusCode::NOT_FOUND,
                Json(api::ApiError {
                    error: "machine not found".into(),
                    code: "not_found".into(),
                    request_id: "d-req-1".into(),
                    machine: None,
                    oldest: None,
                    quota: None,
                }),
            )
                .into_response(),
        }
    }
    async fn patch_machine(
        State(d): D,
        Path(id): Path<String>,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        d.patches.lock().unwrap().push((id.clone(), body));
        get_machine(State(d), Path(id)).await
    }
    async fn delete_machine(State(d): D, Path(id): Path<String>) -> StatusCode {
        let mut ms = d.machines.lock().unwrap();
        let before = ms.len();
        ms.retain(|m| m.id != id);
        if ms.len() == before {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::NO_CONTENT
        }
    }
    async fn start_machine(State(d): D, Path(id): Path<String>) -> Response {
        let ms = d.machines.lock().unwrap();
        match ms.iter().find(|m| m.id == id) {
            Some(m) => {
                let mut out = Json(m.clone()).into_response();
                out.headers_mut()
                    .insert("x-request-id", HeaderValue::from_static("d-req-2"));
                out
            }
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
    async fn stop_machine(State(d): D, Path(id): Path<String>) -> Response {
        let mut ms = d.machines.lock().unwrap();
        match ms.iter_mut().find(|m| m.id == id) {
            Some(m) => {
                m.state = api::state::STOPPED.into();
                Json(m.clone()).into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
    /// A move on the host: the machine joins the namespace; a namespace the daemon already
    /// has is a restart on a new address, else a rename.
    async fn move_machine(
        State(d): D,
        Path(id): Path<String>,
        Json(req): Json<api::MoveRequest>,
    ) -> Response {
        // Production moves are detached: losing the client cannot cancel host-side work.
        tokio::spawn(move_inner(d, id, req)).await.unwrap()
    }
    async fn move_inner(d: Arc<Daemon>, id: String, req: api::MoveRequest) -> Response {
        let gate = d.move_gate.lock().unwrap().clone();
        if let Some((entered, release)) = gate {
            entered.notify_one();
            release.notified().await;
        }
        let mut ms = d.machines.lock().unwrap();
        let joins = ms.iter().any(|m| m.namespace == req.namespace);
        let Some(m) = ms.iter_mut().find(|m| m.id == id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let (from, previous_ip) = (m.namespace.clone(), m.ip.clone());
        m.namespace = req.namespace;
        if joins {
            m.ip = "10.9.0.7".into();
        }
        if let Some(done) = d.move_finished.lock().unwrap().as_ref() {
            done.notify_one();
        }
        Json(api::MoveResult {
            machine: m.clone(),
            from,
            previous_ip,
            restarted: joins,
        })
        .into_response()
    }
    async fn make_backup(State(d): D, Path(id): Path<String>) -> Response {
        let b = serde_json::json!({
            "id": "20261029T100000.000Z", "machine_id": id, "namespace": "t1", "name": "web",
            "created_at": "2026-10-29T10:00:00Z", "bytes": 1, "incremental": false, "disks": [],
            "host": d.id,
        });
        (StatusCode::CREATED, Json(b)).into_response()
    }
    /// The store is shared: every host answers for every machine id, with nothing here.
    async fn sandbox_lookup(State(d): D, Json(query): Json<api::SandboxRequestLookup>) -> Response {
        d.sandbox_lookups.lock().unwrap().push(query);
        if let Some(to) = d.sandbox_lookup_redirect.lock().unwrap().clone() {
            return axum::response::Redirect::temporary(&to).into_response();
        }
        let (status, body) = d.sandbox_lookup.lock().unwrap().clone().unwrap_or((
            StatusCode::NOT_FOUND,
            serde_json::json!({"code":"sandbox_request_unknown","error":"not accepted"}),
        ));
        (status, Json(body)).into_response()
    }
    async fn snapshots(State(d): D) -> Response {
        let gate = d.snapshots_gate.lock().unwrap().take();
        if let Some((started, release)) = gate {
            started.notify_one();
            if tokio::time::timeout(std::time::Duration::from_secs(5), release.notified())
                .await
                .is_err()
            {
                return StatusCode::GATEWAY_TIMEOUT.into_response();
            }
        }
        if let Some(refusal) = *d.snapshots_refusal.lock().unwrap() {
            return refusal.into_response();
        }
        Json(d.snapshots.lock().unwrap().clone()).into_response()
    }
    async fn backups(State(d): D) -> Json<Vec<serde_json::Value>> {
        Json(d.backup_records.lock().unwrap().clone())
    }
    /// The backups of the daemon's machines, destroyed ones' included: one of a machine named
    /// after the daemon.
    async fn all_backups(State(d): D) -> Json<Vec<serde_json::Value>> {
        Json(vec![serde_json::json!({
            "id": "20261021T101500.123Z", "machine_id": format!("m_{}", d.id), "namespace": "t1",
            "name": "db", "created_at": "2026-10-21T10:15:00Z", "bytes": 1,
            "incremental": false, "disks": []
        })])
    }
    async fn delete_backup() -> StatusCode {
        StatusCode::NO_CONTENT
    }
    async fn add_endpoint(State(d): D, Path(id): Path<String>) -> Response {
        if !d.machines.lock().unwrap().iter().any(|m| m.id == id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        (StatusCode::CREATED, Json(d.add_endpoint(&id))).into_response()
    }
    async fn endpoints(State(d): D) -> Json<Vec<api::Endpoint>> {
        Json(d.endpoints.lock().unwrap().clone())
    }
    async fn get_endpoint(State(d): D, Path(id): Path<String>) -> Response {
        let eps = d.endpoints.lock().unwrap();
        match eps.iter().find(|e| e.id == id) {
            Some(e) => Json(e.clone()).into_response(),
            None => err(StatusCode::NOT_FOUND, "not_found", "endpoint not found").into_response(),
        }
    }
    async fn delete_endpoint(State(d): D, Path(id): Path<String>) -> StatusCode {
        let mut eps = d.endpoints.lock().unwrap();
        let before = eps.len();
        eps.retain(|e| e.id != id);
        if eps.len() == before {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::NO_CONTENT
        }
    }
    /// A line per machine, the namespace's when asked, as the daemon's top.
    async fn top(
        State(d): D,
        Query(q): Query<HashMap<String, String>>,
    ) -> Json<Vec<api::TopMachine>> {
        let ms = d.machines.lock().unwrap();
        Json(
            ms.iter()
                .filter(|m| q.get("namespace").is_none_or(|t| *t == m.namespace))
                .map(|m| api::TopMachine {
                    machine_id: m.id.clone(),
                    namespace: m.namespace.clone(),
                    name: m.name.clone(),
                    cpu_percent: 1.5,
                    window_sec: 15.0,
                    ..Default::default()
                })
                .collect(),
        )
    }
    /// One closed bucket of a machine named after the daemon; a range the daemon would refuse
    /// (no `from`) is refused here too.
    async fn usage(State(d): D, uri: Uri) -> Response {
        if !uri.query().unwrap_or("").contains("from=") {
            return err(StatusCode::BAD_REQUEST, "invalid", "from is required").into_response();
        }
        Json(vec![api::UsageBucket {
            hour: "2026-10-20T14:00:00Z".parse().unwrap(),
            machine_id: format!("m_{}", d.id),
            namespace: "t1".into(),
            closed: true,
            ..Default::default()
        }])
        .into_response()
    }
    /// The daemon's read, with its cursor rules: the events after `since` that match, up to
    /// `limit`; `next` the last returned when the page is full, else the last seq. With
    /// `watch`, NDJSON kept open: the backlog, then what the test sends.
    async fn events(State(d): D, uri: Uri, Query(q): Query<EventsQuery>) -> Response {
        // The `reason` filter, which the fleet does not read, and the log's identity.
        let reasons: Vec<String> = uri
            .query()
            .unwrap_or("")
            .split('&')
            .filter_map(|kv| kv.strip_prefix("reason="))
            .flat_map(|list| list.split(',').map(String::from))
            .collect();
        let log = [(api::LOG_HEADER, format!("log-{}", d.id))];
        let since: u64 = q.since.as_deref().unwrap_or("0").parse().unwrap_or(0);
        let limit = api::events_limit(q.limit);
        let evs = d.events.lock().unwrap().clone();
        let last = evs.last().map_or(0, |e| e.seq);
        if since > last {
            return (log, err(StatusCode::GONE, "gone", "past the last event")).into_response();
        }
        let mut page: Vec<api::Event> = evs
            .into_iter()
            .filter(|e| e.seq > since)
            .filter(|e| q.namespace.as_deref().is_none_or(|t| t == e.namespace))
            .filter(|e| q.machine.as_deref().is_none_or(|m| m == e.machine_id))
            .filter(|e| reasons.is_empty() || reasons.contains(&e.reason))
            .collect();
        page.truncate(limit);
        if q.watch {
            let (tx, rx) = tokio::sync::mpsc::channel::<String>(16);
            for e in &page {
                tx.try_send(serde_json::to_string(e).unwrap() + "\n")
                    .unwrap();
            }
            *d.watcher.lock().unwrap() = Some(tx);
            let lines = futures::stream::unfold(rx, |mut rx| async move {
                rx.recv()
                    .await
                    .map(|l| (Ok::<_, std::convert::Infallible>(l), rx))
            });
            return (
                log,
                [(header::CONTENT_TYPE, "application/x-ndjson")],
                Body::from_stream(lines),
            )
                .into_response();
        }
        let next = match page.len() == limit {
            true => page.last().map_or(last, |e| e.seq),
            false => last,
        };
        (
            log,
            Json(api::EventsPage {
                events: page,
                next: next.to_string(),
            }),
        )
            .into_response()
    }
    async fn egress_signals(State(d): D) -> Json<api::EgressSignals> {
        Json(api::EgressSignals {
            log_id: format!("log-{}", d.id),
            seq: 9,
            raised: d.raised.lock().unwrap().clone(),
        })
    }
    // Every request is recorded, with its query, and checked for the daemon's token.
    async fn record(State(d): D, req: Request, next: axum::middleware::Next) -> Response {
        let line = format!(
            "{} {}",
            req.method(),
            req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("")
        );
        d.calls.lock().unwrap().push(line);
        if let Some(v) = req.headers().get(header::IF_MATCH) {
            d.if_match
                .lock()
                .unwrap()
                .push(v.to_str().unwrap().to_string());
        }
        if !d.token.is_empty() && bearer(req.headers()) != d.token {
            return err(StatusCode::UNAUTHORIZED, "unauthorized", "bad token").into_response();
        }
        next.run(req).await
    }
    async fn warm_claim(
        State(d): D,
        Path((namespace, pool)): Path<(String, String)>,
        Json(request): Json<api::ClaimWarmPoolRequest>,
    ) -> Response {
        d.calls.lock().unwrap().push(format!(
            "POST /v1/namespaces/{namespace}/warm-pools/{pool}/claims"
        ));
        if let Some(hook) = d.on_create.lock().unwrap().as_ref() {
            hook();
        }
        let mut machines = d.machines.lock().unwrap();
        let Some(machine) = machines.iter_mut().find(|m| m.namespace == namespace) else {
            return err(StatusCode::CONFLICT, "pool_empty", "pool empty").into_response();
        };
        machine.name = request.name;
        Json(machine.clone()).into_response()
    }
    async fn lineages(State(d): D) -> Response {
        if let Some((status, body)) = d.lineage_answer.lock().unwrap().clone() {
            return (status, body).into_response();
        }
        Json(Vec::<api::Lineage>::new()).into_response()
    }
    let app = Router::new()
        .route(
            "/v1/namespaces/:id/warm-pools/:pool/claims",
            post(warm_claim),
        )
        .route("/v1/status", get(status))
        .route("/v1/lineages", get(lineages))
        .route("/v1/sandbox-requests/lookup", post(sandbox_lookup))
        .route("/v1/namespaces", get(namespaces))
        // What the fleet polls, as every daemon serves it (ADR 0055).
        .route("/v1/tenants", get(namespaces))
        .route(
            "/v1/namespaces/:id",
            get(get_namespace).delete(delete_namespace),
        )
        .route(
            "/v1/namespaces/:id/gateway",
            axum::routing::put(set_gateway).delete(delete_gateway),
        )
        .route("/v1/machines", get(list).post(create))
        .route(
            "/v1/machines/:id",
            get(get_machine).patch(patch_machine).delete(delete_machine),
        )
        .route("/v1/machines/:id/start", post(start_machine))
        .route("/v1/machines/:id/stop", post(stop_machine))
        .route("/v1/machines/:id/move", post(move_machine))
        .route("/v1/machines/:id/logs", get(logs))
        .route("/v1/machines/:id/exec", get(exec_session))
        .route("/v1/machines/:id/exec/stream/v1", get(exec_stream_v1))
        .route("/v1/namespaces/:id/quota", get(get_quota).put(put_quota))
        .route("/v1/namespaces/:id/quota/at/:version", put(put_quota_at))
        .route(
            "/v1/namespaces/:id/gateway/at/:generation",
            put(set_gateway_at),
        )
        .route("/v1/machines/:id/snapshots", get(snapshots))
        .route("/v1/machines/:id/backups", get(backups).post(make_backup))
        .route(
            "/v1/machines/:id/backups/:backup",
            axum::routing::delete(delete_backup),
        )
        .route("/v1/backups", get(all_backups))
        .route("/v1/machines/:id/endpoints", post(add_endpoint))
        .route("/v1/endpoints", get(endpoints))
        .route("/v1/usage", get(usage))
        .route("/v1/top", get(top))
        .route("/v1/events", get(events))
        .route("/v1/egress-signals", get(egress_signals))
        .route(
            "/v1/endpoints/:id",
            get(get_endpoint).delete(delete_endpoint),
        )
        .layer(axum::middleware::from_fn_with_state(stub.clone(), record))
        .with_state(stub.clone());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let app = app.into_make_service();
    let url = match cert {
        None => {
            tokio::spawn(axum_server::from_tcp(listener).serve(app));
            format!("http://{addr}")
        }
        Some(c) => {
            let cfg = api::tls::server_config(
                c.cert.pem().as_bytes(),
                c.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap();
            let cfg = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(cfg));
            tokio::spawn(axum_server::from_tcp_rustls(listener, cfg).serve(app));
            format!("https://{addr}")
        }
    };
    Running { url, stub }
}
