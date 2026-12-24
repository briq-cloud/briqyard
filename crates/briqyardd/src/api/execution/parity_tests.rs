use super::*;
use crate::machine::tests::channel_manager;
use briqyard_api::execution::{
    admission::{ActivePhase, Role},
    KeyRole,
};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn ordinary_unauthenticated_malformed_post_is_unsupported_media_type() {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use tower::ServiceExt;
    let manager = channel_manager().await;
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(&dir.path().join("journal"), Role::Host("h_test".into())).unwrap();
    let channel = HostExecutionChannel::new(
        manager,
        journal,
        "installer-secret".into(),
        "execution-secret".into(),
        vec![VerificationKey {
            kid: "authority-key".into(),
            role: KeyRole::Authority,
            issuer: "authority".into(),
            authority: Some("authority-1".into()),
            public_key: [7; 32],
        }],
        "central".into(),
        "authority".into(),
        "runtime".into(),
        1,
    )
    .unwrap();
    let response = router(Arc::new(channel))
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/execution/v1/register")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

fn ordinary_channel(
    manager: Manager,
    journal: Journal,
    registration: &HostRegistration,
) -> HostExecutionChannel {
    HostExecutionChannel::new(
        manager,
        journal,
        "installer-secret".into(),
        "execution-secret".into(),
        vec![
            VerificationKey {
                kid: registration.key_id.clone(),
                role: KeyRole::Authority,
                issuer: "authority".into(),
                authority: Some(registration.authority.clone()),
                public_key: registration.public_key,
            },
            VerificationKey {
                kid: "central".into(),
                role: KeyRole::Central,
                issuer: "central".into(),
                authority: None,
                public_key: [1; 32],
            },
        ],
        "central".into(),
        "authority".into(),
        "runtime".into(),
        1,
    )
    .unwrap()
}

#[tokio::test]
async fn ordinary_revocation_after_ownership_failure_ends_live_lease() {
    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use tower::ServiceExt;
    let manager = channel_manager().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let fixture = test_fixtures::active_operation(&path);
    let before = std::fs::read(path.join("journal.json")).unwrap();
    let channel = ordinary_channel(manager, fixture.journal, &fixture.registration);
    let (_owner, lease) = test_fixtures::reserve_ordinary(
        &channel.active,
        &fixture.permit.admission,
        &fixture.active,
    );
    assert!(lease
        .observe(&fixture.active, &test_fixtures::sample())
        .is_ok());
    std::fs::rename(path.join("writer.lock"), path.join("old.lock")).unwrap();
    std::os::unix::fs::symlink(path.join("old.lock"), path.join("writer.lock")).unwrap();
    let response = router(Arc::new(channel))
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/execution/v1/revoke")
                .header(header::AUTHORIZATION, "Bearer installer-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&Revoke {
                        id: "delegation".into(),
                        version: 1,
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(lease
        .observe(&fixture.active, &test_fixtures::sample())
        .is_err());
    let after = std::fs::read(path.join("journal.json")).unwrap();
    assert_eq!(after, before);
    let stored: serde_json::Value = serde_json::from_slice(&after).unwrap();
    assert_eq!(
        stored["active_operations"][&fixture.permit.admission]["phase"],
        serde_json::to_value(ActivePhase::Active).unwrap(),
    );
}

#[tokio::test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux qualified execution clock"
)]
async fn ordinary_queued_registration_reads_state_after_its_turn() {
    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use tower::ServiceExt;
    let manager = channel_manager().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let fixture = test_fixtures::active_operation(&path);
    let channel = Arc::new(ordinary_channel(
        manager,
        fixture.journal,
        &fixture.registration,
    ));
    let successor = HostRegistration {
        epoch: "successor-epoch".into(),
        generation: 2,
        ..fixture.registration.clone()
    };
    let turn = channel.hold_ordinary_admission_for_test().await;
    let request = router(channel.clone()).oneshot(
        Request::builder()
            .method(Method::POST)
            .uri("/internal/execution/v1/register")
            .header(header::AUTHORIZATION, "Bearer installer-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&successor).unwrap()))
            .unwrap(),
    );
    tokio::pin!(request);
    assert!(futures::poll!(&mut request).is_pending());
    {
        let mut journal = channel.journal.lock().await;
        journal
            .register_host(successor.clone(), channel.clock().unwrap())
            .unwrap();
    }
    drop(turn);
    let response = tokio::time::timeout(Duration::from_secs(2), request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let journal = channel.journal.lock().await;
    assert_eq!(journal.registration().unwrap(), Some(&successor));
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path.join("journal.json")).unwrap()).unwrap();
    assert_eq!(
        stored["fences"][&successor.authority].as_str(),
        Some(successor.epoch.as_str())
    );
    assert!(stored["retired"][&fixture.registration.authority]
        .as_array()
        .unwrap()
        .contains(&serde_json::Value::String(fixture.registration.epoch)));
    drop(journal);
}

#[tokio::test]
async fn ordinary_constructor_does_not_recheck_journal_ownership() {
    let manager = channel_manager().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let journal = Journal::open(&path, Role::Host("h_test".into())).unwrap();
    std::fs::rename(path.join("writer.lock"), path.join("old.lock")).unwrap();
    std::os::unix::fs::symlink(path.join("old.lock"), path.join("writer.lock")).unwrap();
    HostExecutionChannel::new(
        manager,
        journal,
        "installer-secret".into(),
        "execution-secret".into(),
        vec![VerificationKey {
            kid: "authority-key".into(),
            role: KeyRole::Authority,
            issuer: "authority".into(),
            authority: Some("authority-1".into()),
            public_key: [7; 32],
        }],
        "central".into(),
        "authority".into(),
        "runtime".into(),
        1,
    )
    .unwrap();
}

#[tokio::test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux qualified execution clock"
)]
async fn a_running_legacy_exec_delays_only_its_own_installations_control_requests() {
    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use tower::ServiceExt;
    let manager = channel_manager().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let fixture = test_fixtures::active_operation(&path);
    let channel = Arc::new(ordinary_channel(
        manager,
        fixture.journal,
        &fixture.registration,
    ));
    // Briq "a" has a legacy exec in flight: its first write is done, so the
    // admission fence is back, but its in-flight fence is held until it ends.
    let mut long = fence::ExecHold::new(
        channel.fences.read("a").await,
        channel.fences.try_inflight("a"),
        true,
        "legacy",
        "a".into(),
    );
    long.first_ack();
    let post = |uri: &'static str, body: Vec<u8>| {
        let router = router(channel.clone());
        async move {
            router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header(header::AUTHORIZATION, "Bearer installer-secret")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };
    let invalidate = |installation: &str| {
        serde_json::to_vec(&Invalidate {
            installation: installation.into(),
            generation: 1,
        })
        .unwrap()
    };
    // Another briq's invalidate is not delayed by the long exec.
    let other = tokio::time::timeout(
        Duration::from_secs(2),
        post("/internal/execution/v1/invalidate", invalidate("b")),
    )
    .await
    .expect("another installation must not wait for a running exec");
    assert_eq!(other, StatusCode::OK);
    // The same briq's invalidate still waits for its running command.
    let own = post("/internal/execution/v1/invalidate", invalidate("a"));
    tokio::pin!(own);
    assert!(futures::poll!(&mut own).is_pending());
    drop(long);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), own)
            .await
            .unwrap(),
        StatusCode::OK
    );
    // An unknown delegation takes the host lock and is counted.
    assert_eq!(channel.fences.fallbacks(), 0);
    post(
        "/internal/execution/v1/revoke",
        serde_json::to_vec(&Revoke {
            id: "never-installed".into(),
            version: 1,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(channel.fences.fallbacks(), 1);
}
