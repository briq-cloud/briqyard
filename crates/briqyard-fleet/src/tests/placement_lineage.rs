//! ADR 0153: a lineage host is a preference answered as a hit or a reasoned miss.

use super::placement_admission::{admit, body, cfg, consumer, put_host};
use super::*;
use serde_json::json;

fn world() -> Fleet {
    world_with_lineages(true)
}

fn world_with_lineages(enabled: bool) -> Fleet {
    let mut cfg = cfg();
    cfg.placement.volume_lineages = enabled;
    let fleet = fleet(cfg);
    for (id, region) in [("h1", "bhs"), ("h2", "bhs"), ("h3", "gra"), ("h4", "gra")] {
        put_host(&fleet, id, region, 10_000, 1_000);
        fleet
            .st
            .reg
            .lock()
            .unwrap()
            .hosts
            .get_mut(id)
            .unwrap()
            .volume_lineage_v1 = true;
    }
    fleet
}

fn from(host: &str) -> serde_json::Value {
    json!({"lineage": "cache_main", "host": host})
}

#[tokio::test]
async fn a_local_capable_host_is_a_durable_hit() {
    let fleet = world();
    let mut requirement = consumer(256);
    requirement["volume_from"] = from("h1");
    let (status, answer) = admit(
        &fleet,
        "ns",
        "req_one",
        body(&["bhs", "gra"], vec![requirement.clone()]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["host"], "h1");
    assert_eq!(answer["volume"], json!({"hit": true}));
    let replay = admit(
        &fleet,
        "ns",
        "req_one",
        body(&["bhs", "gra"], vec![requirement]),
    )
    .await;
    assert_eq!(replay.0, StatusCode::OK);
    assert_eq!(replay.1, answer);
}

#[tokio::test]
async fn capacity_and_busy_misses_walk_normally() {
    let fleet = world();
    fleet
        .st
        .reg
        .lock()
        .unwrap()
        .hosts
        .get_mut("h1")
        .unwrap()
        .used
        .memory_mb = 10_000;
    let mut requirement = consumer(256);
    requirement["volume_from"] = from("h1");
    let (status, answer) = admit(
        &fleet,
        "ns",
        "capacity",
        body(&["bhs", "gra"], vec![requirement.clone()]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_ne!(answer["host"], "h1");
    assert_eq!(
        answer["volume"],
        json!({"hit": false, "reason": "capacity"})
    );

    {
        let mut reg = fleet.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h1").unwrap();
        host.used.memory_mb = 1_000;
        host.boots_at_once = Some(2);
        host.boot_queue = Some(8);
        reg.hosts.get_mut("h2").unwrap().boot_queue = Some(8);
        reg.hosts.get_mut("h2").unwrap().boots_at_once = Some(2);
    }
    let answer = admit(
        &fleet,
        "other",
        "busy",
        json!({
            "regions": ["bhs", "gra"], "spill_when_busy": true, "requirements": [requirement]
        }),
    )
    .await;
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
    assert_eq!(answer.1["region"], "gra");
    assert_eq!(answer.1["volume"], json!({"hit": false, "reason": "busy"}));
}

#[tokio::test]
async fn unavailable_and_pinned_hosts_are_reasoned_misses() {
    let fleet = world();
    let mut requirement = consumer(256);
    requirement["volume_from"] = from("missing");
    let (status, answer) = admit(
        &fleet,
        "ns",
        "missing",
        body(&["bhs"], vec![requirement.clone()]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["volume"],
        json!({"hit": false, "reason": "host_unavailable"})
    );

    requirement["volume_from"] = from("h1");
    fleet.st.reg.lock().unwrap().pin("pinned", "h2");
    let (status, answer) = admit(
        &fleet,
        "pinned",
        "pinned",
        body(&["bhs"], vec![requirement]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["host"], "h2");
    assert_eq!(
        answer["volume"],
        json!({"hit": false, "reason": "namespace"})
    );
}

#[tokio::test]
async fn an_ordinary_walk_back_on_the_lineage_host_is_a_hit() {
    let fleet = world();
    {
        let mut reg = fleet.st.reg.lock().unwrap();
        let host = reg.hosts.get_mut("h1").unwrap();
        host.boots_at_once = Some(2);
        host.boot_queue = Some(2);
    }
    let mut requirement = consumer(256);
    requirement["volume_from"] = from("h1");
    // Default no spill: the preferred check misses busy, but the ordinary walk ignores its queue.
    let (status, answer) = admit(
        &fleet,
        "ns",
        "still_local",
        body(&["bhs", "gra"], vec![requirement]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["host"], "h1");
    assert_eq!(answer["volume"], json!({"hit": true}));
}

#[tokio::test]
async fn a_lineage_host_outside_the_region_allowlist_is_unavailable() {
    let fleet = world();
    let mut requirement = consumer(256);
    requirement["volume_from"] = from("h1");
    let (status, answer) = admit(&fleet, "ns", "region", body(&["gra"], vec![requirement])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["region"], "gra");
    assert_eq!(
        answer["volume"],
        json!({"hit": false, "reason": "host_unavailable"})
    );
}

#[tokio::test]
async fn a_failed_host_fails_the_whole_lineage_listing() {
    let (fleet, daemons) = fleet_with_daemons(1).await;
    *daemons[0].stub.lineage_answer.lock().unwrap() = Some((
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"code":"host_unavailable","error":"lineage state is unreadable"}"#.into(),
    ));
    let (status, _, body) = call(&fleet.st, "GET", "/v1/lineages", "api", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

#[tokio::test]
async fn a_nonempty_lineage_source_requires_an_admission() {
    let fleet = world();
    let body = json!({
        "namespace": "ns", "name": "machine", "image": "alpine:3.20",
        "size": {"vcpus": 1, "memory_mb": 256},
        "volume": {"size_gb": 2, "mount": "/cache", "from": {"lineage": "cache_main", "empty": false}}
    });
    let (status, _, body) = call(&fleet.st, "POST", "/v1/machines", "api", Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn the_fleet_capability_gates_only_new_lineage_admissions() {
    let mut fleet = world_with_lineages(false);
    assert_eq!(
        crate::hosts::status(State(fleet.st.clone())).await.0["volume_lineage_v1"],
        false
    );
    let mut requirement = consumer(256);
    requirement["volume_from"] = from("h1");
    let (status, answer) = admit(
        &fleet,
        "ns",
        "off",
        body(&["bhs"], vec![requirement.clone()]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(fleet.st.reg.lock().unwrap().sandbox_admissions.is_empty());
    Arc::get_mut(&mut fleet.st)
        .unwrap()
        .cfg
        .placement
        .volume_lineages = true;
    assert_eq!(
        crate::hosts::status(State(fleet.st.clone())).await.0["volume_lineage_v1"],
        true
    );
    let (status, answer) = admit(
        &fleet,
        "ns",
        "on",
        body(&["bhs"], vec![requirement.clone()]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    Arc::get_mut(&mut fleet.st)
        .unwrap()
        .cfg
        .placement
        .volume_lineages = false;
    let replay = admit(&fleet, "ns", "on", body(&["bhs"], vec![requirement])).await;
    assert_eq!(replay.0, StatusCode::OK, "{}", replay.1);
}
