use super::*;

const ADD: &str = "/v1/hosts/initially-withdrawn";
const OWNER: &str = "0123456789abcdef0123456789abcdef";
const STATUS: &str = "/v1/hosts/candidate/enrollment";
const READMIT: &str = "/v1/hosts/candidate/readmit";

fn enabled() -> Fleet {
    let mut f = join::joinable();
    Arc::get_mut(&mut f.st)
        .unwrap()
        .cfg
        .initially_withdrawn_hosts = true;
    f
}

fn owner() -> serde_json::Value {
    serde_json::json!({"enrollment_id": OWNER})
}

async fn added(f: &Fleet) {
    let (s, _, text) = call(&f.st, "POST", ADD, "api", Some(request())).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{text}");
    assert_eq!(
        json(&text),
        serde_json::json!({"host_id":"candidate", "enrollment_id":OWNER, "withdrawn":true})
    );
}

fn bootstrap_heartbeat(f: &Fleet) {
    let mut reg = f.st.reg.lock().unwrap();
    let h = reg.hosts.get_mut("candidate").unwrap();
    bootstrap::bootstrapped(h, "done".into(), "aa".repeat(32));
    let mut report = h.clone();
    report.capacity.memory_mb = 4096;
    report.namespaces = vec!["pinned".into()];
    report.enrollment = None;
    reg.heartbeat(report, Utc::now());
}

fn request() -> serde_json::Value {
    serde_json::json!({"ssh":"10.0.0.71", "region":"one", "id":"candidate", "enrollment_id":OWNER})
}

#[tokio::test]
async fn opt_in_add_never_falls_back_to_ordinary_add() {
    let f = join::joinable();
    let (s, _, text) = call(&f.st, "POST", ADD, "api", Some(request())).await;
    assert_eq!(s, StatusCode::CONFLICT, "{text}");
    assert!(!f.st.reg.lock().unwrap().hosts.contains_key("candidate"));
}

#[tokio::test]
async fn ordinary_forget_by_stable_id_and_new_identity_after_retirement() {
    let mut f = enabled();
    Arc::get_mut(&mut f.st).unwrap().cfg.retirement_floor = Some(Default::default());
    seed(&f.st, "initially-withdrawn", 4096, 0, 0, &[]);
    assert_eq!(
        call(&f.st, "DELETE", ADD, "api", None).await.0,
        StatusCode::NO_CONTENT
    );
    seed(&f.st, "old", 4096, 0, 0, &[]);
    f.st.reg.lock().unwrap().hosts.get_mut("old").unwrap().url = "https://10.0.0.71:7420".into();
    assert_eq!(
        call(&f.st, "POST", "/v1/hosts/old/retirement", "api", None)
            .await
            .0,
        StatusCode::OK
    );
    let mut old = request();
    old["id"] = "old".into();
    assert_eq!(
        call(&f.st, "POST", ADD, "api", Some(old)).await.0,
        StatusCode::CONFLICT
    );
    added(&f).await;
    let reg = f.st.reg.lock().unwrap();
    assert!(!reg.hosts.contains_key("old"));
    assert!(reg.retirements.contains_key("old"));
    assert!(reg.hosts["candidate"].withdrawn());
}

#[tokio::test]
async fn static_alias_and_pending_old_retire_cannot_overwrite_the_new_enrollment() {
    let mut f = enabled();
    let static_alias = config::StaticHost {
        id: "another".into(),
        url: "https://10.0.0.71:7420".into(),
        ..Default::default()
    };
    Arc::get_mut(&mut f.st)
        .unwrap()
        .cfg
        .hosts
        .push(static_alias.clone());
    assert_eq!(
        call(&f.st, "POST", ADD, "api", Some(request())).await.0,
        StatusCode::CONFLICT
    );
    Arc::get_mut(&mut f.st).unwrap().cfg.hosts.clear();
    added(&f).await;
    let old = HostRec {
        id: "candidate".into(),
        state: "retiring".into(),
        ..Default::default()
    };
    assert!(retired(&f.st, &old).await.is_err());
    let mut cfg = f.st.cfg.clone();
    cfg.hosts.push(static_alias);
    assert!(load_registry(&cfg, &f.st.state_path).is_err());
    assert!(f.st.reg.lock().unwrap().hosts["candidate"].withdrawn());
}

#[tokio::test]
async fn enrollment_authentication_idempotent_add_and_owner_conflicts() {
    let f = enabled();
    assert_eq!(
        call(&f.st, "POST", ADD, "host-token", Some(request()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let mut bad = request();
    bad["enrollment_id"] = "invalid".into();
    assert_eq!(
        call(&f.st, "POST", ADD, "api", Some(bad)).await.0,
        StatusCode::BAD_REQUEST
    );
    assert!(f.st.reg.lock().unwrap().hosts.is_empty());
    added(&f).await;
    let token = f.st.reg.lock().unwrap().hosts["candidate"].token.clone();
    assert_eq!(
        call(&f.st, "POST", ADD, "api", Some(request())).await.0,
        StatusCode::OK
    );
    assert!(f.st.reg.lock().unwrap().hosts["candidate"].token == token);
    for field in ["region", "enrollment_id"] {
        let mut other = request();
        other[field] = "ffffffffffffffffffffffffffffffff".into();
        assert_eq!(
            call(&f.st, "POST", ADD, "api", Some(other)).await.0,
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        call(&f.st, "POST", READMIT, "api", Some(owner())).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&f.st, "GET", STATUS, "", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &f.st,
            "POST",
            READMIT,
            "api",
            Some(serde_json::json!({"enrollment_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let committed = Registry::load(&f.st.state_path).unwrap();
    assert!(committed.hosts["candidate"].withdrawn());
}

#[tokio::test]
async fn bootstrap_upgrade_and_restart_do_not_release_enrollment() {
    let f = enabled();
    added(&f).await;
    bootstrap_heartbeat(&f);
    assert_eq!(
        f.st.reg.lock().unwrap().hosts["candidate"].to_api().state,
        "withdrawn"
    );
    for (method, path) in [
        ("POST", "/v1/hosts/candidate/undrain"),
        ("POST", "/v1/hosts/candidate/drain"),
        ("POST", "/v1/hosts/candidate/retire"),
        ("DELETE", "/v1/hosts/candidate?force=true"),
    ] {
        assert_eq!(
            call(&f.st, method, path, "api", None).await.0,
            StatusCode::CONFLICT,
            "{path}"
        );
    }
    let was = f.st.reg.lock().unwrap().hosts["candidate"].clone();
    upgrade::prepare_before_withdraw(&f.st, &was, "test", async { Ok(()) })
        .await
        .unwrap();
    assert!(f.st.reg.lock().unwrap().hosts["candidate"].withdrawn());
    assert_eq!(
        call(&f.st, "POST", READMIT, "api", Some(owner())).await.0,
        StatusCode::CONFLICT
    );
    let interrupted = load_registry(&f.st.cfg, &f.st.state_path).unwrap();
    assert!(interrupted.hosts["candidate"].withdrawn());
    assert_eq!(interrupted.hosts["candidate"].state, "draining");
    upgrade::finish(
        &f.st,
        &was,
        "test",
        false,
        Ok(("test".into(), Default::default())),
    )
    .await
    .unwrap();
    let mut restored = load_registry(&f.st.cfg, &f.st.state_path).unwrap();
    assert!(restored.hosts["candidate"].withdrawn());
    assert!(restored
        .place("pinned", "one", 1, 0, 0, &f.st.policy)
        .is_none());
    assert!(restored
        .place("new", "one", 1, 0, 0, &f.st.policy)
        .is_none());
    let mut cfg = f.st.cfg.clone();
    cfg.initially_withdrawn_hosts = false;
    assert!(load_registry(&cfg, &f.st.state_path).is_err());
}

#[tokio::test]
async fn bootstrap_and_release_wait_for_durable_write_even_if_caller_leaves() {
    let f = enabled();
    let turn = f.st.written.clone().lock_owned().await;
    let mut add = Box::pin(call(&f.st, "POST", ADD, "api", Some(request())));
    assert!(futures::poll!(&mut add).is_pending());
    assert!(bootstrap::to_install(&f.st.reg.lock().unwrap()).is_empty());
    assert_eq!(
        call(&f.st, "GET", STATUS, "api", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(add);
    drop(turn);
    f.st.save().await.unwrap();
    assert_eq!(bootstrap::to_install(&f.st.reg.lock().unwrap()).len(), 1);
    bootstrap_heartbeat(&f);
    f.st.save().await.unwrap();
    let turn = f.st.written.clone().lock_owned().await;
    let mut release = Box::pin(call(&f.st, "POST", READMIT, "api", Some(owner())));
    assert!(futures::poll!(&mut release).is_pending());
    {
        let mut reg = f.st.reg.lock().unwrap();
        let h = &reg.hosts["candidate"];
        assert!(h.withdrawn());
        assert!(!h.accepts_enrollment_create());
        assert!(reg.place("pinned", "one", 1, 0, 0, &f.st.policy).is_none());
    }
    assert_eq!(
        call(&f.st, "GET", STATUS, "api", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(release);
    drop(turn);
    assert!(f
        .st
        .save_with(|_, _| Err(std::io::Error::other("injected failed sync")))
        .await
        .is_err());
    assert!(f.st.reg.lock().unwrap().hosts["candidate"].withdrawn());
    assert!(Registry::load(&f.st.state_path).unwrap().hosts["candidate"].withdrawn());
    f.st.save().await.unwrap();
    let (_, _, observed) = call(&f.st, "GET", STATUS, "api", None).await;
    assert_eq!(json(&observed)["withdrawn"], false);
    assert_eq!(
        call(&f.st, "POST", READMIT, "api", Some(owner())).await.0,
        StatusCode::OK
    );
    assert!(!load_registry(&f.st.cfg, &f.st.state_path).unwrap().hosts["candidate"].withdrawn());
    assert_eq!(
        f.st.reg
            .lock()
            .unwrap()
            .place("pinned", "one", 1, 0, 0, &f.st.policy)
            .as_deref(),
        Some("candidate")
    );
}
