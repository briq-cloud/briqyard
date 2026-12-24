use super::*;
use crate::machine::tests::{harness_config, Harness};
use briqyard_api::move_reader::Format;

async fn source_with_raw_http_hold(phase: HostPhase) -> (Harness, EndpointRec) {
    let h = harness_config(|cfg| {
        cfg.ingress.http = "127.0.0.1:8080".into();
        cfg.ingress.domain = "example.test".into();
    })
    .await;
    h.ready().await;
    let old = EndpointRec {
        id: "ep_old".into(),
        machine_id: "m_old".into(),
        namespace: "old-namespace".into(),
        port: 80,
        protocol: "http".into(),
        host_port: None,
        host: "web.Example.TEST".into(),
        created_at: Utc::now(),
    };
    let source = HostMove {
        format: Format::V1,
        identity: MoveIdentity {
            operation: "mv_old".into(),
            machine: old.machine_id.clone(),
            namespace: old.namespace.clone(),
            stopped_version: 3,
            source: "h_source".into(),
            target: "h_target".into(),
            endpoints: vec![old.id.clone()],
        },
        daemon: h.m.inner.host_id.clone(),
        phase,
        cleanup_parent_guid: None,
    };
    let store = &h.m.inner.store;
    store
        .put_durable(RECORDS, &old.machine_id, &source)
        .unwrap();
    store.put_durable("endpoints", &old.id, &old).unwrap();
    h.m.load_records(true).unwrap();
    (h, old)
}

#[tokio::test]
async fn raw_source_hostname_cannot_be_allocated_in_a_different_case() {
    for phase in [HostPhase::SourceFenced, HostPhase::SourceRetired] {
        let (h, old) = source_with_raw_http_hold(phase).await;
        let observer = h.m.create_made(h.request("observer")).await.unwrap();
        assert!(h.m.endpoint(&old.id).is_none());
        let endpoint = |label: &str| api::CreateEndpointRequest {
            port: 80,
            protocol: "http".into(),
            host: label.into(),
        };
        let reuse = h.m.create_endpoint(&observer.id, endpoint("web"));
        assert!(
            matches!(
                &reuse,
                Err(MError::Invalid(reason)) if reason == "host web.example.test is taken"
            ),
            "{reuse:?}"
        );
        let ordinary =
            h.m.create_endpoint(&observer.id, endpoint("unrelated"))
                .unwrap();
        assert_eq!(ordinary.host, "unrelated.example.test");
    }
}

#[tokio::test]
async fn reader_refuses_an_existing_ordinary_hostname_alias_of_a_raw_source_hold() {
    let (h, old) = source_with_raw_http_hold(HostPhase::SourceRetired).await;
    let replacement = EndpointRec {
        id: "ep_replacement".into(),
        machine_id: "m_replacement".into(),
        namespace: "replacement".into(),
        host: old.host.to_ascii_lowercase(),
        ..old
    };
    h.m.inner
        .store
        .put_durable("endpoints", &replacement.id, &replacement)
        .unwrap();
    assert!(h.m.load_records(true).is_err());
}
