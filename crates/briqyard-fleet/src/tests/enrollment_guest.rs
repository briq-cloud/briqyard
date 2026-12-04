//! Run in the disposable native two-host lane, after both real daemons are ready.
//! The fleet is private to the test. Its add handler creates W's enrollment record;
//! the fixture substitutes bootstrap completion and relays the installed daemon's
//! status as a heartbeat. It does not exercise SSH, installation, or TLS enrollment.

use super::*;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

const WITHDRAWN: &str = "enrollment-target";
const PEER: &str = "enrollment-peer";
const TARGET_URL: &str = "http://127.0.0.2:27420";
const TARGET_TOKEN: &str = "fc2-token";
const PEER_URL: &str = "http://127.0.0.1:7420";

#[tokio::test]
#[ignore = "requires the disposable two-host native KVM fixture"]
async fn withdrawn_host_enrollment_with_real_guests() {
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted"),
        "requires a disposable GitHub-hosted runner"
    );
    assert!(std::path::Path::new("/dev/kvm").exists(), "requires KVM");
    let enrollment = bootstrap::new_token();
    let prefix = format!("native-enroll-{enrollment}");
    let target = Daemon {
        http: client_builder().no_proxy().build().unwrap(),
        id: WITHDRAWN,
        url: TARGET_URL,
        token: TARGET_TOKEN,
    };
    let peer = Daemon {
        http: target.http.clone(),
        id: PEER,
        url: PEER_URL,
        token: "",
    };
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
            "bootstrap": {"enabled": true},
            "hosts": [{"id": PEER, "url": PEER_URL, "region": PEER}],
            "placement": {"down_after_sec": 600},
        }))
        .expect("test fleet config"),
    );
    Arc::get_mut(&mut f.st).unwrap().http = client_builder().no_proxy().build().unwrap();

    let scenario = tokio::spawn(exercise(
        f.st.clone(),
        target.clone(),
        peer.clone(),
        enrollment,
        prefix.clone(),
    ));
    let result = scenario.await;
    let (target_clean, peer_clean) = tokio::join!(target.cleanup(&prefix), peer.cleanup(&prefix));
    result.expect("enrollment scenario panicked");
    target_clean.expect("clean target test guests and namespaces");
    peer_clean.expect("clean peer test guests and namespaces");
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
        w.url = target.url.into();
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
    let path = format!("/v1/machines/{}", created.id);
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
        .call(reqwest::Method::GET, &path)
        .await
        .expect("guest on expected daemon")
        .json()
        .await
        .expect("guest state on expected daemon");
    assert_eq!(observed.id, created.id);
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
    created.id
}

#[derive(Clone)]
struct Daemon {
    http: reqwest::Client,
    id: &'static str,
    url: &'static str,
    token: &'static str,
}

impl Daemon {
    async fn call(&self, method: reqwest::Method, path: &str) -> Result<reqwest::Response> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.url))
            .timeout(std::time::Duration::from_secs(45));
        if !self.token.is_empty() {
            request = request.bearer_auth(self.token);
        }
        Ok(request.send().await?.error_for_status()?)
    }

    async fn status(&self) -> Result<api::Status> {
        Ok(self
            .call(reqwest::Method::GET, "/v1/status")
            .await?
            .json()
            .await?)
    }

    async fn register(&self, st: &Arc<AppState>) {
        let status = self.status().await.expect("read real target status");
        let namespaces: Vec<api::Namespace> = self
            .call(reqwest::Method::GET, "/v1/namespaces")
            .await
            .expect("read target namespaces")
            .json()
            .await
            .expect("target namespaces");
        let mut heartbeat = serde_json::to_value(&status).unwrap();
        heartbeat["id"] = status.host_id.into();
        heartbeat["url"] = self.url.into();
        heartbeat["namespaces"] = json!(namespaces.into_iter().map(|ns| ns.id).collect::<Vec<_>>());
        let heartbeat: api::RegisterHostRequest =
            serde_json::from_value(heartbeat).expect("heartbeat from daemon status");
        let (status, _, _) = call(
            st,
            "POST",
            "/v1/hosts/register",
            self.token,
            Some(serde_json::to_value(heartbeat).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "register real target");
    }

    async fn cleanup(&self, prefix: &str) -> Result<()> {
        for suffix in ["exact", "peer", "auto"] {
            let namespace = format!("{prefix}-{suffix}");
            let machines: Vec<api::Machine> = self
                .call(
                    reqwest::Method::GET,
                    &format!("/v1/machines?namespace={namespace}"),
                )
                .await?
                .json()
                .await?;
            for machine in machines {
                ensure!(machine.namespace == namespace && api::valid_id(&machine.id));
                self.call(
                    reqwest::Method::DELETE,
                    &format!("/v1/machines/{}", machine.id),
                )
                .await
                .context("delete test machine")?;
            }
            self.call(
                reqwest::Method::DELETE,
                &format!("/v1/namespaces/{namespace}"),
            )
            .await
            .context("delete test namespace")?;
        }
        Ok(())
    }
}
