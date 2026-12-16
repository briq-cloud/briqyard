//! Run in the disposable native two-host lane, after both real daemons are ready.
//! Each case's fleet is private to the test; the lane's own fleet is not touched.
//! Enrollment: the add handler creates W's enrollment record; the fixture substitutes
//! bootstrap completion and relays the installed daemon's status as a heartbeat. It does
//! not exercise SSH, installation, or TLS enrollment.
//! Retirement: both daemons are static hosts. The target is retired once its real guest
//! is gone, then the fleet restarts from its saved registry and a file-loaded floor.

use super::*;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddrV4};

const WITHDRAWN: &str = "enrollment-target";
const PEER: &str = "enrollment-peer";
const TARGET_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 27420);
const TARGET_TOKEN: &str = "fc2-token";
const PEER_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7420);
const RETIRING: &str = "retirement-target";
const CONTINUING: &str = "retirement-peer";
/// The namespace suffixes and machine names a run owns, on either daemon.
const OWNED: [(&str, &str); 6] = [
    ("exact", "qualification"),
    ("peer", "ordinary"),
    ("auto", "readmitted"),
    ("retire-target", "retiring"),
    ("retire-peer", "preserved"),
    ("retire-continuity", "continuity"),
];

fn fixture() -> (String, Daemon, Daemon) {
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted"),
        "requires a disposable GitHub-hosted runner"
    );
    assert!(std::path::Path::new("/dev/kvm").exists(), "requires KVM");
    let enrollment = std::env::var("BRIQYARD_FIXTURE_ENROLLMENT").expect("outer harness run ID");
    assert!(
        api::valid_host_operation_id(&enrollment),
        "invalid harness run ID"
    );
    let target = Daemon {
        id: WITHDRAWN,
        address: TARGET_ADDR,
        token: TARGET_TOKEN,
    };
    let peer = Daemon {
        id: PEER,
        address: PEER_ADDR,
        token: "",
    };
    (enrollment, target, peer)
}

#[tokio::test]
#[ignore = "requires the disposable two-host native KVM fixture"]
async fn cleanup_owned_enrollment_guests() {
    let (enrollment, target, peer) = fixture();
    let cleanup = async {
        let (a, b) = tokio::join!(target.cleanup(&enrollment), peer.cleanup(&enrollment));
        a.and(b)
    };
    tokio::time::timeout(std::time::Duration::from_secs(90), cleanup)
        .await
        .expect("fixture cleanup exceeded its deadline")
        .expect("fixture cleanup failed");
}

#[tokio::test]
#[ignore = "requires the disposable two-host native KVM fixture"]
async fn withdrawn_host_enrollment_with_real_guests() {
    let (enrollment, target, peer) = fixture();
    let prefix = format!("native-enroll-{enrollment}");
    let target_status = target.status().await.expect("target daemon status");
    let peer_status = peer.status().await.expect("peer daemon status");
    assert_ne!(target_status.host_id, peer_status.host_id);
    for status in [target_status, peer_status] {
        assert!(!status.vmm_version.is_empty(), "requires a real VMM");
        assert!(status.tls_fingerprint.is_empty(), "expected plain HTTP");
    }

    let mut f = fleet(
        serde_json::from_value(json!({
            "token": bootstrap::new_token(),
            "initially_withdrawn_hosts": true,
            "retirement_floor": {},
            "bootstrap": {"enabled": true},
            "hosts": [{"id": PEER, "url": peer.url(), "region": PEER}],
            "placement": {"down_after_sec": 600},
        }))
        .expect("test fleet config"),
    );
    Arc::get_mut(&mut f.st).unwrap().http = client_builder().no_proxy().build().unwrap();

    exercise(f.st, target, peer, enrollment, prefix).await;
}

#[tokio::test]
#[ignore = "requires the disposable two-host native KVM fixture"]
async fn permanent_retirement_of_an_emptied_real_guest_host() {
    let (run, target, peer) = fixture();
    let target = Daemon {
        id: RETIRING,
        ..target
    };
    let peer = Daemon {
        id: CONTINUING,
        ..peer
    };
    let prefix = format!("native-enroll-{run}-retire");
    let token = bootstrap::new_token();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("fleet.yaml");
    let config = |floor: Value| {
        let hosts: Vec<Value> = [&target, &peer]
            .into_iter()
            .map(|d| json!({"id": d.id, "url": d.url(), "token": d.token, "region": d.id}))
            .collect();
        let cfg = json!({"token": token, "retirement_floor": floor, "hosts": hosts,
            "placement": {"down_after_sec": 600}});
        std::fs::write(&file, cfg.to_string()).unwrap();
        config::Config::load(Some(&file)).expect("fleet config from file")
    };
    let f = private_fleet(config(json!({})));
    let st = &f.st;
    target.register(st).await;
    assert!(!poll_static_hosts_once(st).await, "poll both real daemons");

    let retiring_ns = format!("{prefix}-target");
    let retiring = place(st, &target, &retiring_ns, "retiring", RETIRING).await;
    let preserved = format!("{prefix}-peer");
    let preserved = place(st, &peer, &preserved, "preserved", CONTINUING).await;
    assert!(!poll_static_hosts_once(st).await);
    let path = format!("/v1/hosts/{RETIRING}/retirement");
    let (status, _, body) = call(st, "POST", &path, &st.cfg.token, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "retire under a real guest");
    assert_eq!(json(&body)["code"], "host_not_empty");

    for path in [
        format!("/v1/machines/{retiring}"),
        format!("/v1/namespaces/{retiring_ns}"),
    ] {
        let (status, _, _) = call(st, "DELETE", &path, &st.cfg.token, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "empty the target");
    }
    target.assert_empty().await;
    assert!(!poll_static_hosts_once(st).await);
    let (status, headers, receipt) = call(st, "POST", &path, &st.cfg.token, None).await;
    assert_eq!(status, StatusCode::OK, "retire the emptied host: {receipt}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let retired: api::HostRetirement = serde_json::from_str(&receipt).expect("receipt");
    assert_eq!(retired.host_id, RETIRING);
    let id = &retired.retirement_id;
    assert!(api::HostRetirement::valid_retirement_id(id));
    assert!(!retired.member);
    assert!(json(&receipt).get("retirement_floor_version").is_none());
    for method in ["POST", "GET"] {
        let (status, _, again) = call(st, method, &path, &st.cfg.token, None).await;
        assert_eq!(status, StatusCode::OK, "{method} the receipt again");
        assert_eq!(json(&again), json(&receipt));
    }
    let (status, _, _) = call(st, "GET", &path, target.token, None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the host token reads no receipt"
    );
    let floor = format!("{path}/floor");
    let (status, _, body) = call(st, "GET", &floor, &st.cfg.token, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "no floor pair loaded yet");
    assert_eq!(json(&body)["code"], "retirement_floor_unconfirmed");
    let member = format!("/v1/hosts/{CONTINUING}/retirement/floor");
    let (status, _, body) = call(st, "GET", &member, &st.cfg.token, None).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a current member has no floor"
    );
    assert_eq!(json(&body)["code"], "host_member");
    assert_retired(st, &target, &retiring_ns).await;
    running(st, &peer, &preserved, "preserved").await;
    let continuity = format!("{prefix}-continuity");
    let continuity = place(st, &peer, &continuity, "continuity", CONTINUING).await;

    let other = config(json!({ RETIRING: "0".repeat(32) }));
    assert!(
        load_registry(&other, &st.state_path).is_err(),
        "a floor pair that is not the receipt's"
    );
    let trusted = config(json!({ RETIRING: retired.retirement_id }));
    let reg = load_registry(&trusted, &st.state_path).expect("restart on the trusted floor");
    assert!(
        !reg.hosts.contains_key(RETIRING),
        "static startup re-added it"
    );
    let mut restarted = private_fleet(trusted);
    Arc::get_mut(&mut restarted.st).unwrap().reg = RegLock::new(reg);
    let st = &restarted.st;
    st.save().await.unwrap();
    let (status, headers, body) = call(st, "GET", &floor, &st.cfg.token, None).await;
    assert_eq!(status, StatusCode::OK, "floor-confirmed receipt: {body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let mut expected = json(&receipt);
    expected["retirement_floor_version"] = 1.into();
    assert_eq!(json(&body), expected);
    assert_retired(st, &target, &retiring_ns).await;
    running(st, &peer, &preserved, "preserved").await;
    running(st, &peer, &continuity, "continuity").await;
    target.assert_empty().await;
}

fn private_fleet(cfg: config::Config) -> Fleet {
    let mut f = fleet(cfg);
    Arc::get_mut(&mut f.st).unwrap().http = client_builder().no_proxy().build().unwrap();
    f
}

/// A retired static host stays out across polls, its credential is refused, and its
/// region has no capacity. A create that leaked would be owned by the run's cleanup.
async fn assert_retired(st: &Arc<AppState>, target: &Daemon, namespace: &str) {
    assert!(!poll_static_hosts_once(st).await, "poll after retirement");
    assert!(
        hosts(st).iter().all(|h| h.id != target.id),
        "a static poll re-added the retired host"
    );
    let (status, body) = target.heartbeat(st).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the retired host's heartbeat"
    );
    assert_eq!(json(&body)["code"], "unknown_host");
    let (status, _, body) = call(
        st,
        "POST",
        "/v1/machines",
        &st.cfg.token,
        Some(create(namespace, "retiring", target.id)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the retired region"
    );
    assert_eq!(json(&body)["code"], "capacity");
}

async fn exercise(
    st: Arc<AppState>,
    target: Daemon,
    peer: Daemon,
    enrollment: String,
    prefix: String,
) {
    assert!(!poll_static_hosts_once(&st).await, "poll real peer");
    let add = json!({"id": WITHDRAWN, "ssh": "127.0.0.2", "region": WITHDRAWN,
        "enrollment_id": enrollment});
    let (status, _, _) = call(
        &st,
        "POST",
        "/v1/hosts/initially-withdrawn",
        &st.cfg.token,
        Some(add),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "add initially withdrawn");
    let host_path = format!("/v1/hosts/{WITHDRAWN}");
    assert_enrollment(&st, &host_path, &enrollment).await;

    {
        let mut reg = st.reg.lock().unwrap();
        let w = reg.hosts.get_mut(WITHDRAWN).unwrap();
        w.url = target.url();
        w.token = target.token.into();
        bootstrap::bootstrapped(w, "disposable KVM fixture".into(), String::new());
    }
    target.register(&st).await;
    assert_enrollment(&st, &host_path, &enrollment).await;

    let auto = format!("{prefix}-auto");
    assert_withdrawn(&st, &auto).await;

    let exact = format!("{prefix}-exact");
    let (status, _, body) = call_with(
        &st,
        std::net::Ipv4Addr::LOCALHOST.into(),
        &[("x-briqyard-placement-request-id", &bootstrap::new_token())],
        "POST",
        &format!("{host_path}/machines"),
        &st.cfg.token,
        Some(create(&exact, "qualification", "")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "exact host under withdrawal");
    let exact_guest = assert_guest(&st, &target, &exact, "qualification", &body).await;
    target.register(&st).await;
    assert_enrollment(&st, &host_path, &enrollment).await;
    assert_withdrawn(&st, &auto).await;

    let peer_ns = format!("{prefix}-peer");
    let peer_guest = place(&st, &peer, &peer_ns, "ordinary", "").await;

    for path in [
        format!("/v1/machines/{exact_guest}"),
        format!("/v1/namespaces/{exact}"),
    ] {
        let (status, _, _) = call(&st, "DELETE", &path, &st.cfg.token, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "clean qualification guest");
    }
    target.register(&st).await;
    let (status, _, _) = call(
        &st,
        "POST",
        &format!("{host_path}/readmit"),
        &st.cfg.token,
        Some(json!({"enrollment_id": enrollment})),
    )
    .await;
    assert!(status.is_success(), "readmit by owner: {status}");
    let auto_guest = place(&st, &target, &auto, "readmitted", WITHDRAWN).await;
    assert_ne!(exact_guest, auto_guest, "ordinary create is not a replay");
    assert_ne!(peer_guest, auto_guest);

    for path in [
        format!("/v1/machines/{auto_guest}"),
        format!("/v1/namespaces/{auto}"),
    ] {
        let (status, _, _) = call(&st, "DELETE", &path, &st.cfg.token, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "empty the readmitted host");
    }
    target.assert_empty().await;
    target.register(&st).await;
    guarded_retirement(&st, &enrollment).await;
}

async fn guarded_retirement(st: &Arc<AppState>, enrollment: &str) {
    let route = format!("/v1/hosts/{WITHDRAWN}/retirement/expected");
    let read = |id: &str| format!("{route}?tls_fingerprint=&enrollment_id={id}");
    let body = |id: &str| json!({"tls_fingerprint": "", "enrollment_id": id});
    let first = if enrollment.starts_with('0') {
        '1'
    } else {
        '0'
    };
    let other = format!("{first}{}", &enrollment[1..]);
    let unchanged = || {
        let reg = st.reg.lock().unwrap();
        assert!(reg.hosts.contains_key(WITHDRAWN));
        assert!(!reg.retirements.contains_key(WITHDRAWN));
        (
            reg.rev(),
            st.written_rev.load(Ordering::Acquire),
            std::fs::read(&st.state_path).unwrap(),
        )
    };
    let before = unchanged();
    let (status, _, response) = call(st, "GET", &read(enrollment), &st.cfg.token, None).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "guarded preflight: {response}"
    );
    assert_eq!(json(&response)["code"], "host_member");
    assert!(unchanged() == before, "preflight changed the registry");
    let (status, _, response) = call(st, "POST", &route, &st.cfg.token, Some(body(&other))).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "wrong predecessor: {response}"
    );
    assert_eq!(json(&response)["code"], "predecessor_mismatch");
    assert!(
        unchanged() == before,
        "mismatched POST changed the registry"
    );

    let (status, headers, receipt) =
        call(st, "POST", &route, &st.cfg.token, Some(body(enrollment))).await;
    assert_eq!(status, StatusCode::OK, "guarded retirement: {receipt}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let retired: api::HostRetirement = serde_json::from_str(&receipt).expect("guarded receipt");
    assert_eq!(retired.host_id, WITHDRAWN);
    assert!(!retired.member);
    assert!(api::HostRetirement::valid_retirement_id(
        &retired.retirement_id
    ));

    let cfg = st.cfg.clone();
    let reg = load_registry(&cfg, &st.state_path).expect("load guarded retirement");
    assert!(!reg.hosts.contains_key(WITHDRAWN));
    let mut restarted = private_fleet(cfg);
    Arc::get_mut(&mut restarted.st).unwrap().reg = RegLock::new(reg);
    let st = &restarted.st;
    st.save().await.unwrap();
    let (status, _, response) = call(st, "GET", &read(&other), &st.cfg.token, None).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "wrong replay identity: {response}"
    );
    assert_eq!(json(&response)["code"], "predecessor_mismatch");
    for (method, uri, payload) in [
        ("GET", read(enrollment), None),
        ("POST", route, Some(body(enrollment))),
    ] {
        let (status, headers, response) = call(st, method, &uri, &st.cfg.token, payload).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{method} guarded replay: {response}"
        );
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(json(&response), json(&receipt));
    }
}

async fn assert_enrollment(st: &Arc<AppState>, host_path: &str, enrollment: &str) {
    let (status, _, body) = call(
        st,
        "GET",
        &format!("{host_path}/enrollment"),
        &st.cfg.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "read enrollment");
    assert_eq!(json(&body)["enrollment_id"], enrollment);
    assert_eq!(json(&body)["withdrawn"], true);
}

async fn assert_withdrawn(st: &Arc<AppState>, namespace: &str) {
    let (status, _, body) = call(
        st,
        "POST",
        "/v1/machines",
        &st.cfg.token,
        Some(create(namespace, "readmitted", WITHDRAWN)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "withdrawn region");
    assert_eq!(json(&body)["code"], "capacity");
}

fn create(namespace: &str, name: &str, region: &str) -> Value {
    json!({
        "namespace": namespace, "name": name, "region": region, "image": "alpine:3.20",
        "size": {"vcpus": 1, "memory_mb": 128}, "cmd": ["sleep", "600"], "start": true,
    })
}

async fn place(
    st: &Arc<AppState>,
    host: &Daemon,
    namespace: &str,
    name: &str,
    region: &str,
) -> String {
    let (status, _, body) = call(
        st,
        "POST",
        "/v1/machines",
        &st.cfg.token,
        Some(create(namespace, name, region)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "ordinary placement of {name}");
    assert_guest(st, host, namespace, name, &body).await
}

async fn assert_guest(
    st: &Arc<AppState>,
    host: &Daemon,
    namespace: &str,
    name: &str,
    create_body: &str,
) -> String {
    let created: api::Machine = serde_json::from_str(create_body).expect("accepted machine");
    assert_eq!(created.namespace, namespace);
    assert_eq!(created.name, name);
    assert!(api::valid_id(&created.id));
    running(st, host, &created.id, name).await;
    created.id
}

async fn running(st: &Arc<AppState>, host: &Daemon, id: &str, name: &str) {
    let path = format!("/v1/machines/{id}");
    let (status, headers, body) = call(
        st,
        "POST",
        &format!("{path}/wait?for=running&timeout=120"),
        &st.cfg.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "wait for {name} to boot");
    assert_eq!(headers["x-briqyard-host"], host.id);
    assert_eq!(json(&body)["state"], "running");
    let observed: api::Machine = host
        .get(&path)
        .await
        .expect("guest state on expected daemon");
    assert_eq!(observed.id, id);
    assert_eq!(observed.state, "running");
    let (status, headers, body) = call(
        st,
        "POST",
        &format!("{path}/exec"),
        &st.cfg.token,
        Some(json!({"cmd": ["hostname"], "wake": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "exec in {name}");
    assert_eq!(headers["x-briqyard-host"], host.id);
    let exec: api::ExecResult = serde_json::from_str(&body).expect("guest exec output");
    assert!(!exec.timed_out);
    assert_eq!(exec.exit_code, 0);
    assert_eq!(exec.stdout.trim(), name);
}

#[derive(Clone)]
struct Daemon {
    id: &'static str,
    address: SocketAddrV4,
    token: &'static str,
}

impl Daemon {
    fn url(&self) -> String {
        assert!(self.address.ip().is_loopback());
        format!("http://{}", self.address)
    }

    async fn call(&self, method: Method, path: &str) -> Result<Bytes> {
        use http_body_util::{BodyExt, Empty, Limited};
        use hyper_util::rt::TokioIo;
        ensure!(
            self.address.ip().is_loopback(),
            "fixture requires a loopback socket"
        );
        let uri = path.parse::<http::Uri>()?;
        ensure!(
            uri.scheme().is_none() && uri.authority().is_none() && path.starts_with("/v1/"),
            "fixture requires an origin-form API path"
        );
        tokio::time::timeout(std::time::Duration::from_secs(45), async {
            let socket = tokio::net::TcpStream::connect(self.address).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
            let mut request = http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, self.address.to_string())
                .header(header::CONNECTION, "close");
            if !self.token.is_empty() {
                request = request.header(header::AUTHORIZATION, format!("Bearer {}", self.token));
            }
            let exchange = async move {
                let response = sender
                    .send_request(request.body(Empty::<Bytes>::new())?)
                    .await?;
                ensure!(
                    response.status().is_success(),
                    "unexpected fixture response"
                );
                let body = Limited::new(response.into_body(), 2 * 1024 * 1024)
                    .collect()
                    .await
                    .map_err(|_| anyhow::anyhow!("invalid or oversized fixture response"))?;
                Ok(body.to_bytes())
            };
            let (_, result) = tokio::join!(connection, exchange);
            result
        })
        .await?
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        Ok(serde_json::from_slice(
            &self.call(Method::GET, path).await?,
        )?)
    }

    async fn status(&self) -> Result<api::Status> {
        self.get("/v1/status").await
    }

    async fn register(&self, st: &Arc<AppState>) {
        let (status, body) = self.heartbeat(st).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "register real target: {body}"
        );
    }

    async fn assert_empty(&self) {
        let status = self.status().await.expect("target status");
        let namespaces: Vec<api::Namespace> =
            self.get("/v1/namespaces").await.expect("target namespaces");
        assert_eq!(status.machines, 0, "{} reports machines", self.id);
        assert!(namespaces.is_empty(), "{} reports namespaces", self.id);
    }

    async fn heartbeat(&self, st: &Arc<AppState>) -> (StatusCode, String) {
        let status = self.status().await.expect("read real target status");
        let namespaces: Vec<api::Namespace> =
            self.get("/v1/namespaces").await.expect("target namespaces");
        let mut heartbeat = serde_json::to_value(&status).unwrap();
        heartbeat["id"] = status.host_id.into();
        heartbeat["url"] = self.url().into();
        heartbeat["namespaces"] = json!(namespaces.into_iter().map(|ns| ns.id).collect::<Vec<_>>());
        let heartbeat: api::RegisterHostRequest =
            serde_json::from_value(heartbeat).expect("heartbeat from daemon status");
        let (status, _, body) = call(
            st,
            "POST",
            "/v1/hosts/register",
            self.token,
            Some(serde_json::to_value(heartbeat).unwrap()),
        )
        .await;
        (status, body)
    }

    async fn cleanup(&self, enrollment: &str) -> Result<()> {
        ensure!(
            api::valid_host_operation_id(enrollment),
            "invalid fixture owner"
        );
        let mut outcome = Ok(());
        for (suffix, name) in OWNED {
            let namespace = format!("native-enroll-{enrollment}-{suffix}");
            let result = self.clean_namespace(&namespace, name).await;
            if result.is_err() {
                outcome = result;
            }
        }
        outcome
    }

    async fn clean_namespace(&self, namespace: &str, name: &str) -> Result<()> {
        let listing = format!("/v1/machines?namespace={namespace}");
        let machines: Vec<api::Machine> = self.get(&listing).await?;
        ensure!(machines.len() <= 1, "unexpected fixture machine count");
        for machine in machines {
            ensure!(
                machine.namespace == namespace
                    && machine.name == name
                    && api::valid_id(&machine.id),
                "fixture machine identity does not match"
            );
            let path = format!("/v1/machines/{}", machine.id);
            let current: api::Machine = self.get(&path).await?;
            ensure!(
                current.id == machine.id && current.namespace == namespace && current.name == name,
                "fixture machine identity changed"
            );
            self.call(reqwest::Method::DELETE, &path)
                .await
                .context("delete test machine")?;
        }
        let remaining: Vec<api::Machine> = self.get(&listing).await?;
        ensure!(remaining.is_empty(), "fixture machine remains");
        self.call(
            reqwest::Method::DELETE,
            &format!("/v1/namespaces/{namespace}"),
        )
        .await
        .context("delete test namespace")?;
        Ok(())
    }
}

#[tokio::test]
async fn fixture_cleanup_is_bounded_to_the_exact_run_and_qualifier_names() {
    let running = start_daemon("fixture", "").await;
    let local = Daemon {
        id: "fixture",
        address: running
            .url
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap(),
        token: "",
    };
    let run = "0123456789abcdef0123456789abcdef";
    let nonlocal = Daemon {
        address: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 7420),
        ..local.clone()
    };
    assert!(nonlocal
        .call(Method::GET, "/v1/status")
        .await
        .unwrap_err()
        .to_string()
        .contains("loopback"));
    assert!(local
        .call(Method::GET, "http://localhost/v1/status")
        .await
        .unwrap_err()
        .to_string()
        .contains("origin-form"));
    for (suffix, name) in OWNED {
        running
            .stub
            .add(&format!("native-enroll-{run}-{suffix}"), name, 128);
    }
    let neighbor = running
        .stub
        .add("native-enroll-another-exact", "qualification", 128);
    assert!(local.cleanup("untrusted-prefix").await.is_err());
    assert!(running.stub.calls().is_empty());
    local.cleanup(run).await.unwrap();
    local.cleanup(run).await.unwrap();
    let exact = format!("native-enroll-{run}-exact");
    running.stub.add(&exact, "unowned", 128);
    assert!(local.cleanup(run).await.is_err());
    let machines = running.stub.machines.lock().unwrap();
    assert_eq!(machines.len(), 2);
    assert!(machines.iter().any(|m| m.id == neighbor.id));
    assert!(machines
        .iter()
        .any(|m| m.name == "unowned" && m.namespace == exact));
}
