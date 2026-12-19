//! A gateway put at a generation (ADR 0180): the older write of two cannot land after the newer.

use super::gateway::gateway_spec;
use super::*;

fn spec(token: &str) -> api::GatewaySpec {
    api::GatewaySpec {
        env: BTreeMap::from([("TOKEN".to_string(), token.to_string())]),
        ..gateway_spec(3128)
    }
}

impl Manager {
    async fn put(&self, token: &str, generation: Option<u64>) -> Result<api::Namespace, MError> {
        self.ensure_namespace("t1").await.unwrap();
        match generation {
            Some(generation) => self.set_gateway_at("t1", spec(token), generation).await,
            None => self.set_gateway("t1", spec(token)).await,
        }
    }
}

impl Harness {
    fn token(&self, gw: &str) -> String {
        self.stored(gw).unwrap().env["TOKEN"].clone()
    }
}

#[tokio::test]
async fn a_late_put_at_an_older_generation_cannot_land_over_a_newer_one() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let made = h.m.put("a", Some(5)).await.unwrap();
    let gw = made.gateway.unwrap().machine_id;
    assert_eq!(h.gateway_view().generation, Some(5));
    h.m.put("b", Some(6)).await.unwrap();
    assert_eq!(
        (h.token(&gw), h.gateway_view().generation),
        ("b".into(), Some(6))
    );
    h.host.calls();
    h.pool.calls();
    // A, cut earlier, arrives after B: refused, with nothing touched.
    assert!(matches!(
        h.m.put("a", Some(5)).await,
        Err(MError::Conflict(why)) if why.contains("stale gateway generation")
    ));
    assert_eq!(
        (h.token(&gw), h.gateway_view().generation),
        ("b".into(), Some(6))
    );
    let (host, pool) = (h.host.calls(), h.pool.calls());
    // Only the image lookup that precedes the namespace's lock: nothing stops, renames or boots.
    assert!(
        host.is_empty() && pool.iter().all(|c| c.starts_with("list ")),
        "{host:?} {pool:?}"
    );
}

#[tokio::test]
async fn the_generation_is_durable_and_read_back() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let gw =
        h.m.put("a", Some(3))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    assert_eq!(h.stored(&gw).unwrap().gateway_generation, 3);
    h.m.put("b", Some(4)).await.unwrap();
    assert_eq!(h.stored(&gw).unwrap().gateway_generation, 4);
    assert_eq!(
        h.m.namespace("t1").unwrap().gateway.unwrap().generation,
        Some(4)
    );
}

#[tokio::test]
async fn the_same_generation_is_the_same_write_and_no_other() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let gw =
        h.m.put("a", Some(2))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    // A retry of the write whose answer was lost.
    h.m.put("a", Some(2)).await.unwrap();
    // Another spec at the generation another writer holds is a conflict, never a replacement.
    assert!(matches!(
        h.m.put("other", Some(2)).await,
        Err(MError::Conflict(why)) if why.contains("already holds another")
    ));
    assert_eq!(h.token(&gw), "a");
    // The volume's size is part of the spec two writers can disagree on: a collision, not an invalid put.
    let other_volume = api::GatewaySpec {
        volume_gb: Some(2),
        ..spec("a")
    };
    assert!(matches!(
        h.m.set_gateway_at("t1", other_volume, 2).await,
        Err(MError::Conflict(why)) if why.contains("already holds another")
    ));
}

#[tokio::test]
async fn a_newer_generation_with_the_same_spec_moves_the_generation_only() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let gw =
        h.m.put("a", Some(2))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    h.host.calls();
    h.m.put("a", Some(7)).await.unwrap();
    assert_eq!(h.stored(&gw).unwrap().gateway_generation, 7);
    assert!(h.host.calls().is_empty());
    assert!(matches!(
        h.m.put("a", Some(6)).await,
        Err(MError::Conflict(_))
    ));
}

#[tokio::test]
async fn generation_zero_is_refused_and_an_unordered_put_keeps_the_generation() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    assert!(matches!(
        h.m.put("a", Some(0)).await,
        Err(MError::Invalid(_))
    ));
    assert!(h.m.namespace("t1").unwrap().gateway.is_none());
    let gw =
        h.m.put("a", Some(4))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    h.m.put("b", None).await.unwrap();
    assert_eq!(
        (h.token(&gw), h.gateway_view().generation),
        ("b".into(), Some(4))
    );
    // A gateway no write ordered shows none.
    let h = harness("10.64.0.0/22", 4096).await;
    h.with_gateway().await;
    assert_eq!(h.gateway_view().generation, None);
}

#[tokio::test]
async fn two_puts_racing_leave_the_newer_generation_whichever_arrives_first() {
    for newer_first in [false, true] {
        let h = harness("10.64.0.0/22", 4096).await;
        h.ready().await;
        let gw =
            h.m.put("seed", Some(1))
                .await
                .unwrap()
                .gateway
                .unwrap()
                .machine_id;
        let (a, b) = if newer_first {
            let (b, a) = tokio::join!(h.m.put("b", Some(3)), h.m.put("a", Some(2)));
            (a, b)
        } else {
            tokio::join!(h.m.put("a", Some(2)), h.m.put("b", Some(3)))
        };
        assert!(b.is_ok(), "{b:?}");
        assert!(a.is_ok() || matches!(a, Err(MError::Conflict(_))), "{a:?}");
        assert_eq!(
            (h.token(&gw), h.gateway_view().generation),
            ("b".into(), Some(3))
        );
    }
}

#[tokio::test]
async fn a_new_gateways_first_record_carries_its_generation() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    // Recorded, not yet made: a crash here leaves this record, and a late older put must find 7.
    let req = api::CreateMachineRequest {
        namespace: "t1".into(),
        name: GATEWAY_NAME.into(),
        image: gateway_spec(3128).image,
        ports: vec![3128],
        size: gateway_spec(3128).size(),
        gateway_generation: 7,
        ..Default::default()
    };
    let (gw, _) = h.m.record_admitted(req, Some(Role::Gateway)).await.unwrap();
    assert_eq!(h.stored(&gw.snapshot().id).unwrap().gateway_generation, 7);
}

#[tokio::test]
async fn a_put_whose_write_failed_is_answered_only_once_it_is_on_disk() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let gw =
        h.m.put("a", Some(2))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    // The directory sync after the record's rename fails: the put is an error, and its retry
    // (the same spec at the same generation) writes the record again and answers.
    h.m.inner.store.fail_next_sync.store(true, Relaxed);
    assert!(h.m.put("a", Some(3)).await.is_err());
    h.m.put("a", Some(3)).await.unwrap();
    assert_eq!(h.stored(&gw).unwrap().gateway_generation, 3);
    assert!(!h.m.inner.store.fail_next_sync.load(Relaxed));
}

#[tokio::test]
async fn an_ordered_put_never_makes_the_namespace() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    assert!(matches!(
        h.m.set_gateway_at("t2", spec("a"), 1).await,
        Err(MError::NotFound)
    ));
    assert!(h.m.namespace("t2").is_err());
}
