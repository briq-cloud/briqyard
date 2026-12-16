use super::*;
use crate::api::execution::{router, HostExecutionChannel};
use api::execution::{
    admission::{HostOwnership, HostRegistration, InstalledProtection},
    channel::{Protect, ProtectionAck},
    clock::ClockSample,
};
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use tower::ServiceExt;

const REUSE: &str = "reuse";
const WITNESS: &str = "z-max-witness";
const RECEIPTS: &str = "execution-idle-protection";
const RETIREMENT_BATCH: usize = 128;
const INSTALLER: &str = "test-installer";
const EXECUTION: &str = "test-execution";

#[derive(Serialize)]
struct LegacyReceipt<'a> {
    admission: &'a str,
    targets: &'a [Target],
    expires_at_ms: u64,
}

#[tokio::test]
async fn retired_protection_id_is_rejournaled_for_the_same_live_owner() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let mut request = h.request("protection-reuse");
    request.metadata.insert("briq_id".into(), "bq-test".into());
    request.metadata.insert("team".into(), "t1".into());
    let machine = h.m.create_made(request).await.unwrap();
    let entry = h.m.entry(&machine.id).unwrap();
    let incarnation = fc::Incarnation::read(std::process::id()).unwrap();
    {
        let mut live = entry.live.lock().unwrap();
        let vm = live.as_mut().unwrap();
        vm.pid = incarnation.pid;
        vm.incarnation = Some(incarnation.clone());
        let mut record = entry.rec.lock().unwrap();
        record.pid = incarnation.pid;
        record.boot_incarnation = Some(incarnation);
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let journal =
        tokio::sync::Mutex::new(Journal::open(&path, Role::Host("h_test".into())).unwrap());
    let host_instance = journal.lock().await.instance().to_owned();
    let primary = h.m.execution_target(&machine.id, &journal).await.unwrap();
    let public_seeds = vec![primary.clone()];
    let resource_set =
        h.m.execution_resources(
            ExecutionResourceScope {
                primary: &primary,
                required: &public_seeds,
            },
            &journal,
        )
        .await
        .unwrap();
    let owner = HostOwnership {
        installation: "owner".into(),
        generation: 1,
        team: "t1".into(),
        subject: "bq-test".into(),
        metadata_revision: "metadata-1".into(),
        public_resources: vec![PublicResource {
            id: "bq-test".into(),
            target: primary.clone(),
        }],
        primary,
        public_seeds,
        resource_set,
        host_instance,
    };
    h.m.verify_execution_ownership(&owner, &journal)
        .await
        .unwrap();

    let now = ClockSample::read()
        .and_then(|sample| sample.interval())
        .expect("scoped manager tests require a qualified Linux clock");
    let past = Clock {
        now: now.now - 120,
        ..now
    };
    let old_expiry = (past.now + 30) * 1000;
    let key = VerificationKey {
        kid: "authority-test".into(),
        role: KeyRole::Authority,
        issuer: "authority".into(),
        authority: Some("authority-1".into()),
        public_key: [7; 32],
    };
    let mut journal = journal.into_inner();
    journal
        .register_host(
            HostRegistration {
                authority: "authority-1".into(),
                epoch: "authority-epoch-1".into(),
                key_id: key.kid.clone(),
                public_key: key.public_key,
                host_instance: owner.host_instance.clone(),
                generation: 1,
            },
            past,
        )
        .unwrap();
    journal.install_ownership(owner.clone(), past).unwrap();
    let old = InstalledProtection {
        installation: owner.installation.clone(),
        generation: owner.generation,
        admission: REUSE.into(),
        expires_at_ms: old_expiry,
        resources: owner.resource_set.resources.clone(),
        resource_revision: owner.resource_set.revision.clone(),
    };
    let store = &h.m.inner.store;
    let witness_expiry = old_expiry + 1_000;
    for (admission, expires_at_ms) in [(REUSE, old_expiry), (WITNESS, witness_expiry)] {
        journal
            .record_protection(
                InstalledProtection {
                    admission: admission.into(),
                    expires_at_ms,
                    ..old.clone()
                },
                past,
            )
            .unwrap();
        store
            .put_durable(
                RECEIPTS,
                admission,
                &LegacyReceipt {
                    admission,
                    targets: &old.resources,
                    expires_at_ms,
                },
            )
            .unwrap();
    }
    for i in 0..RETIREMENT_BATCH - 2 {
        let admission = format!("legacy-{i}");
        store
            .put_durable(
                RECEIPTS,
                &admission,
                &LegacyReceipt {
                    admission: &admission,
                    targets: &old.resources,
                    expires_at_ms: old_expiry,
                },
            )
            .unwrap();
    }
    let mut protection = idle_protection::Protection::load(store).unwrap();
    protection.settle_drained();
    *h.m.inner.idle_protection.lock().unwrap() = protection;

    let read_journal = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path.join("journal.json")).unwrap()).unwrap()
    };
    let before = read_journal();
    let channel = HostExecutionChannel::new(
        h.m.clone(),
        journal,
        INSTALLER.into(),
        EXECUTION.into(),
        vec![key],
        "central".into(),
        "authority".into(),
        "runtime".into(),
        1,
    )
    .unwrap();
    let app = router(Arc::new(channel));
    let protect = |token: &str, admission: &str, expires_at_ms| {
        app.clone().oneshot(
            Request::post("/internal/execution/v1/protect")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&Protect {
                        installation: owner.installation.clone(),
                        generation: owner.generation,
                        admission: admission.into(),
                        expires_at_ms,
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
    };
    let native = |id| store.get::<serde_json::Value>(RECEIPTS, id).unwrap();
    assert_eq!(native(REUSE).unwrap()["expires_at_ms"], old_expiry);
    let fresh_expiry = ClockSample::read().unwrap().upper_ms().unwrap() + 40_000;
    assert_eq!(
        protect(INSTALLER, "sweep-trigger", fresh_expiry)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert!(
        native(REUSE).is_none(),
        "the redundant native receipt must retire"
    );
    assert_eq!(native(WITNESS).unwrap()["expires_at_ms"], witness_expiry);
    let retired = read_journal();
    assert_eq!(
        retired["protections"][REUSE],
        serde_json::to_value(&old).unwrap()
    );

    assert_eq!(
        protect(EXECUTION, REUSE, fresh_expiry)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        protect(INSTALLER, REUSE, old_expiry)
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert!(native(REUSE).is_none());
    assert_eq!(read_journal(), retired);

    let response = protect(INSTALLER, REUSE, fresh_expiry).await.unwrap();
    let fresh_native = native(REUSE).expect("the fresh native protection must be installed");
    assert_eq!(fresh_native["expires_at_ms"], fresh_expiry);
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "fresh native receipt must be acknowledged by the current owner's journal"
    );
    let ack: ProtectionAck =
        serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(
        ack,
        ProtectionAck {
            admission: REUSE.into(),
            expires_at_ms: fresh_expiry,
            resources: old.resources.clone(),
            revision: old.resource_revision.clone(),
        }
    );
    let after = read_journal();
    assert_eq!(
        after["protections"][REUSE],
        serde_json::to_value(InstalledProtection {
            expires_at_ms: fresh_expiry,
            ..old
        })
        .unwrap()
    );
    for key in ["ownership", "prepared", "admissions", "allocations"] {
        assert_eq!(
            after[key], before[key],
            "protection reuse must not change {key}"
        );
    }

    assert_eq!(
        protect(INSTALLER, REUSE, fresh_expiry + 1_000)
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(native(REUSE), Some(fresh_native));
    assert_eq!(read_journal(), after);
}
