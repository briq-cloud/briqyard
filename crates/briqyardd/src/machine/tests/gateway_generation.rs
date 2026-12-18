//! A gateway put at a generation (ADR 0180): the older write of two cannot land after the newer.

use super::gateway::gateway_spec;
use super::*;

fn put(token: &str, generation: Option<u64>) -> api::GatewaySpec {
    api::GatewaySpec {
        env: BTreeMap::from([("TOKEN".to_string(), token.to_string())]),
        generation,
        ..gateway_spec(3128)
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
    let made = h.m.set_gateway("t1", put("a", Some(5))).await.unwrap();
    let gw = made.gateway.unwrap().machine_id;
    assert_eq!(h.gateway_view().generation, Some(5));
    h.m.set_gateway("t1", put("b", Some(6))).await.unwrap();
    assert_eq!(
        (h.token(&gw), h.gateway_view().generation),
        ("b".into(), Some(6))
    );
    h.host.calls();
    h.pool.calls();
    // A, cut earlier, arrives after B: refused, with nothing touched.
    assert!(matches!(
        h.m.set_gateway("t1", put("a", Some(5))).await,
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
        h.m.set_gateway("t1", put("a", Some(3)))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    assert_eq!(h.stored(&gw).unwrap().gateway_generation, 3);
    h.m.set_gateway("t1", put("b", Some(4))).await.unwrap();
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
        h.m.set_gateway("t1", put("a", Some(2)))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    // A retry of the write whose answer was lost.
    h.m.set_gateway("t1", put("a", Some(2))).await.unwrap();
    // Another spec at the generation another writer holds is a conflict, never a replacement.
    assert!(matches!(
        h.m.set_gateway("t1", put("other", Some(2))).await,
        Err(MError::Conflict(why)) if why.contains("already holds another")
    ));
    assert_eq!(h.token(&gw), "a");
}

#[tokio::test]
async fn a_newer_generation_with_the_same_spec_moves_the_generation_only() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let gw =
        h.m.set_gateway("t1", put("a", Some(2)))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    h.host.calls();
    h.m.set_gateway("t1", put("a", Some(7))).await.unwrap();
    assert_eq!(h.stored(&gw).unwrap().gateway_generation, 7);
    assert!(h.host.calls().is_empty());
    assert!(matches!(
        h.m.set_gateway("t1", put("a", Some(6))).await,
        Err(MError::Conflict(_))
    ));
}

#[tokio::test]
async fn generation_zero_is_refused_and_an_unordered_put_keeps_the_generation() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    assert!(matches!(
        h.m.set_gateway("t1", put("a", Some(0))).await,
        Err(MError::Invalid(_))
    ));
    assert!(h.m.namespace("t1").unwrap().gateway.is_none());
    let gw =
        h.m.set_gateway("t1", put("a", Some(4)))
            .await
            .unwrap()
            .gateway
            .unwrap()
            .machine_id;
    h.m.set_gateway("t1", put("b", None)).await.unwrap();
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
            h.m.set_gateway("t1", put("seed", Some(1)))
                .await
                .unwrap()
                .gateway
                .unwrap()
                .machine_id;
        let (older, newer) = (put("a", Some(2)), put("b", Some(3)));
        let (a, b) = if newer_first {
            let (b, a) = tokio::join!(h.m.set_gateway("t1", newer), h.m.set_gateway("t1", older));
            (a, b)
        } else {
            tokio::join!(h.m.set_gateway("t1", older), h.m.set_gateway("t1", newer))
        };
        assert!(b.is_ok(), "{b:?}");
        assert!(a.is_ok() || matches!(a, Err(MError::Conflict(_))), "{a:?}");
        assert_eq!(
            (h.token(&gw), h.gateway_view().generation),
            ("b".into(), Some(3))
        );
    }
}
