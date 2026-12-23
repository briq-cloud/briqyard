use super::*;
use serde_json::json;

const LOST: &str = "/v1/hosts/h_lost/declare-lost";

fn fixture() -> Fleet {
    let mut f = join::joinable();
    let st = Arc::get_mut(&mut f.st).unwrap();
    st.cfg.retirement_floor = Some(Default::default());
    st.cfg.stopped_move_floor_epoch = Some("epoch_1".into());
    st.cfg.backup.store = format!("file://{}/backup", f._dir.path().display());
    st.cfg.backup.recipient = age::x25519::Identity::generate().to_public().to_string();
    st.backup = backup::Backup::open(&st.cfg.backup).unwrap();
    f
}

fn operation() -> api::move_reader::MoveIdentity {
    api::move_reader::MoveIdentity {
        operation: "mv_1".into(),
        machine: "m_1".into(),
        namespace: "ns_1".into(),
        stopped_version: 4,
        source: "h_lost".into(),
        target: "h_live".into(),
        endpoints: vec![],
    }
}

fn claim(pin: &str, operations: serde_json::Value) -> serde_json::Value {
    json!({
        "acknowledge_permanent_loss": true,
        "expected_predecessor": {
            "tls_fingerprint": pin,
            "enrollment_id": null
        },
        "operations": operations
    })
}

#[tokio::test]
async fn permanent_loss_rejects_missing_acknowledgement_before_host_lookup() {
    let f = fixture();
    let (status, _, body) = call(
        &f.st,
        "POST",
        LOST,
        "api",
        Some(json!({
            "acknowledge_permanent_loss": false,
            "expected_predecessor": {"tls_fingerprint": "x", "enrollment_id": null},
            "operations": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(f.st.reg.lock().unwrap().peer_losses.is_empty());
}

#[tokio::test]
async fn permanent_loss_requires_the_exact_sorted_operation_set() {
    let f = fixture();
    seed(&f.st, "h_lost", 4096, 0, 0, &[]);
    let pin = api::tls::fingerprint(b"lost host cert");
    let identity = operation();
    {
        let mut reg = f.st.reg.lock().unwrap();
        reg.hosts.get_mut("h_lost").unwrap().tls_fingerprint = pin.clone();
        reg.fenced_moves = serde_json::from_value(json!({
            "m_1": {
                "format": "v1",
                "identity": identity,
                "phase": "routed"
            }
        }))
        .unwrap();
    }
    let wrong_generation = api::move_reader::MoveIdentity {
        stopped_version: 3,
        ..operation()
    };
    let (status, _, body) = call(
        &f.st,
        "POST",
        LOST,
        "api",
        Some(claim(&pin, json!([wrong_generation]))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "operation_set_changed");
    assert!(f.st.reg.lock().unwrap().peer_losses.is_empty());
}

#[tokio::test]
async fn permanent_loss_refuses_a_host_that_accepts_a_fresh_connection() {
    let f = fixture();
    seed(&f.st, "h_lost", 4096, 0, 0, &[]);
    let pin = api::tls::fingerprint(b"lost host cert");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    {
        let mut reg = f.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h_lost").unwrap();
        host.tls_fingerprint = pin.clone();
        host.url = format!("http://127.0.0.1:{port}");
        reg.fenced_moves = serde_json::from_value(json!({
            "m_1": {"format": "v1", "identity": operation(), "phase": "routed"}
        }))
        .unwrap();
    }
    let (status, _, body) = call(
        &f.st,
        "POST",
        LOST,
        "api",
        Some(claim(&pin, json!([operation()]))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["code"], "host_reachable_or_unknown");
    assert!(f.st.reg.lock().unwrap().peer_losses.is_empty());
    drop(listener);
}
