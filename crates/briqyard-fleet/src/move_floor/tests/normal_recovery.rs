use super::*;
use crate::registry::{Fence, HostRec};

const EPOCH: &str = "epoch_1";
const DECISION: &str = "fleet/stopped-moves/epoch_1/mv_1/decision.json";

fn staged(abort: bool, terminal: bool) -> Registry {
    let (phase, source, target) = match (abort, terminal) {
        (false, false) => ("routed", "source_fenced", "target_published"),
        (false, true) => ("published", "source_fenced", "target_published"),
        (true, false) => ("preparing", "source_aborted", "target_aborted"),
        (true, true) => ("aborted", "source_aborted", "target_aborted"),
    };
    let mut r = registry(phase);
    let mut identity = r.fenced_moves.iter().next().unwrap().identity.clone();
    identity.endpoints.push("ep_move".into());
    r.fenced_moves.get_mut("m_1").unwrap().identity = identity.clone();
    for id in ["h_a", "h_b"] {
        r.hosts.insert(
            id.into(),
            HostRec {
                id: id.into(),
                ..Default::default()
            },
        );
    }
    r.machines.insert("m_control".into(), "h_a".into());
    let make = |daemon: &str, phase: &str| {
        json!({
            "predecessor": {"tls_fingerprint": briqyard_api::tls::fingerprint(daemon.as_bytes())},
            "host": {"format": "v1", "identity": identity, "daemon": daemon, "phase": phase}
        })
    };
    let decision = serde_json::from_value(
        json!({"source": make("d_a", source), "target": make("d_b", target)}),
    )
    .unwrap();
    r.stopped_move_decisions.insert("m_1".into(), decision);
    r
}

async fn install_decision(store: &ObjectStore, reg: &Registry) -> Vec<u8> {
    let r = reg.fenced_moves.iter().next().unwrap();
    let proof = reg.stopped_move_decisions["m_1"]
        .anchor(EPOCH, &r.identity)
        .unwrap();
    let bytes = serde_json::to_vec(&proof).unwrap();
    store.create_verified_bytes(DECISION, &bytes).await.unwrap();
    bytes
}

fn assert_pending(reg: &Registry) {
    assert!(matches!(reg.fence_machine("m_1"), Fence::Unavailable(_)));
    assert!(matches!(
        reg.fence_endpoint("ep_move"),
        Fence::Unavailable(_)
    ));
    assert!(matches!(reg.fence_namespace("ns"), Fence::Unavailable(_)));
    assert!(matches!(reg.fence_machine("m_control"), Fence::Clear));
    assert_eq!(reg.machines["m_control"], "h_a");
}

fn assert_single_owner(reg: &Registry, owner: &str) {
    assert_eq!(reg.fence_machine("m_1"), Fence::Owner(owner));
    assert_eq!(reg.fence_endpoint("ep_move"), Fence::Owner(owner));
    assert_eq!(reg.fence_namespace("ns"), Fence::Owner(owner));
    assert!(reg.hidden_report(if owner == "h_a" { "h_b" } else { "h_a" }, "ns", "m_1"));
    assert!(matches!(reg.fence_machine("m_control"), Fence::Clear));
}

#[tokio::test]
async fn normal_decision_starts_from_every_local_and_external_write_prefix() {
    for abort in [false, true] {
        let owner = if abort { "h_a" } else { "h_b" };
        for (terminal, external) in [(false, false), (false, true), (true, false), (true, true)] {
            let (root, store) = fixture();
            let state = root.path().join("registry.json");
            let staged = staged(abort, terminal);
            seed_intent(&store, &staged).await;
            let expected = if external {
                Some(install_decision(&store, &staged).await)
            } else {
                None
            };
            if external {
                let mut older = staged.clone();
                older.stopped_move_decisions.clear();
                assert!(verify(Some(EPOCH), Some(&store), &older).await.is_err());
            }
            let persist = |r: &Registry| {
                crate::write_registry(&state, &crate::backup::encode(r)).map_err(Into::into)
            };
            persist(&staged).unwrap();
            let mut loaded = Registry::load(&state).unwrap();
            assert_pending(&loaded);
            verify(Some(EPOCH), Some(&store), &loaded).await.unwrap();
            assert_eq!(
                store.get_bytes_if_present(DECISION).await.unwrap(),
                expected
            );
            verify_startup(Some(EPOCH), Some(&store), &mut loaded, persist)
                .await
                .unwrap();
            assert_single_owner(&loaded, owner);
            let bytes = store.get_small_bytes(DECISION, BYTES).await.unwrap();
            if let Some(external) = expected {
                assert_eq!(external, bytes);
            }
            let mut reloaded = Registry::load(&state).unwrap();
            assert_pending(&reloaded);
            verify_startup(Some(EPOCH), Some(&store), &mut reloaded, persist)
                .await
                .unwrap();
            assert_single_owner(&reloaded, owner);
            assert_eq!(store.get_small_bytes(DECISION, BYTES).await.unwrap(), bytes);
        }
    }
}

#[tokio::test]
async fn normal_decision_cannot_learn_or_publish_from_an_incomplete_epoch() {
    let (_root, store) = fixture();
    let mut r = staged(false, false);
    seed_intent(&store, &r).await;
    store
        .put_bytes("fleet/stopped-moves/epoch_1/zz_not_evidence", b"invalid")
        .await
        .unwrap();
    assert!(verify_startup(Some(EPOCH), Some(&store), &mut r, |_| {
        panic!("no write before verifying the complete epoch")
    })
    .await
    .is_err());
    assert!(store
        .get_bytes_if_present(DECISION)
        .await
        .unwrap()
        .is_none());
    assert_pending(&r);
}

#[tokio::test]
async fn normal_decision_keeps_fleet_fenced_on_stage_or_normalization_save_failure() {
    for external in [false, true] {
        let (_root, store) = fixture();
        let mut r = staged(false, false);
        seed_intent(&store, &r).await;
        if external {
            install_decision(&store, &r).await;
        }
        let deny = |_: &Registry| anyhow::bail!("injected directory sync failure");
        verify_startup(Some(EPOCH), Some(&store), &mut r, deny)
            .await
            .unwrap();
        assert_pending(&r);
        assert_eq!(
            store
                .get_bytes_if_present(DECISION)
                .await
                .unwrap()
                .is_some(),
            external
        );
        verify_startup(Some(EPOCH), Some(&store), &mut r, |_| Ok(()))
            .await
            .unwrap();
        assert_single_owner(&r, "h_b");
    }
}

#[tokio::test]
async fn normal_decision_refuses_an_archive_with_changed_predecessor_evidence() {
    let (_root, store) = fixture();
    let original = staged(false, true);
    seed_intent(&store, &original).await;
    let bytes = install_decision(&store, &original).await;
    let mut record = serde_json::to_value(original).unwrap();
    record["stopped_move_decisions"]["m_1"]["source"]["predecessor"]["tls_fingerprint"] =
        json!(briqyard_api::tls::fingerprint(b"another registration"));
    let mut changed = serde_json::from_value(record).unwrap();
    assert!(
        verify_startup(Some(EPOCH), Some(&store), &mut changed, |_| {
            panic!("never save conflicting evidence")
        })
        .await
        .is_err()
    );
    assert_pending(&changed);
    assert_eq!(store.get_small_bytes(DECISION, BYTES).await.unwrap(), bytes);
}

#[tokio::test]
async fn missing_decision_write_failure_leaves_both_terminal_routes_fenced() {
    for abort in [false, true] {
        let (root, store) = fixture();
        let mut r = staged(abort, true);
        seed_intent(&store, &r).await;
        let blocked = root.path().join(DECISION);
        std::fs::create_dir(&blocked).unwrap();
        verify_startup(Some(EPOCH), Some(&store), &mut r, |_| Ok(()))
            .await
            .unwrap();
        assert_pending(&r);
        std::fs::remove_dir(blocked).unwrap();
        verify_startup(Some(EPOCH), Some(&store), &mut r, |_| Ok(()))
            .await
            .unwrap();
        assert_single_owner(&r, if abort { "h_a" } else { "h_b" });
    }
}

#[tokio::test]
async fn normal_decision_keeps_a_later_participant_loss_fenced_until_sealed() {
    for (lost, survivor, survivor_phase, derived) in [
        ("h_a", "d_b", "target_published", FleetPhase::Published),
        ("h_b", "d_a", "source_fenced", FleetPhase::Lost),
    ] {
        let (_root, store) = fixture();
        let mut r = staged(false, true);
        let identity = r.fenced_moves.iter().next().unwrap().identity.clone();
        let pin = briqyard_api::tls::fingerprint(lost.as_bytes());
        r.hosts.get_mut(lost).unwrap().tls_fingerprint = pin.clone();
        seed_intent(&store, &r).await;
        let bytes = install_decision(&store, &r).await;
        let retirement = "1234567890abcdef1234567890abcdef";
        let mut loss: LossIntent = serde_json::from_value(json!({
            "claim": {
                "acknowledge_permanent_loss": true,
                "expected_predecessor": {"tls_fingerprint": pin},
                "operations": [identity],
            },
            "retirement_id": retirement,
            "outcomes": [{
                "survivor": {"format": "v1", "identity": identity, "daemon": survivor, "phase": survivor_phase},
                "fleet": {"format": "v1", "identity": identity, "phase": derived},
            }],
        })).unwrap();
        for fact in [LossFact::Claim, LossFact::Decision] {
            anchor_loss(EPOCH, &store, lost, fact, &loss, true)
                .await
                .unwrap();
        }
        r.peer_losses.insert(lost.into(), loss.clone());
        verify_startup(Some(EPOCH), Some(&store), &mut r, |_| Ok(()))
            .await
            .unwrap();
        assert_pending(&r);
        r.hosts.remove(lost);
        r.retirements.insert(
            lost.into(),
            crate::retirement::tombstone(Some(pin), None, 1, retirement.into()),
        );
        r.fenced_moves.get_mut("m_1").unwrap().phase = derived;
        loss.finalized = true;
        r.peer_losses.insert(lost.into(), loss.clone());
        verify_startup(Some(EPOCH), Some(&store), &mut r, |_| Ok(()))
            .await
            .unwrap();
        assert_pending(&r);
        anchor_loss(EPOCH, &store, lost, LossFact::Finalized, &loss, true)
            .await
            .unwrap();
        verify_startup(Some(EPOCH), Some(&store), &mut r, |_| Ok(()))
            .await
            .unwrap();
        if derived == FleetPhase::Lost {
            assert!(matches!(r.fence_machine("m_1"), Fence::Lost(_)));
        } else {
            assert_single_owner(&r, "h_b");
        }
        assert_eq!(store.get_small_bytes(DECISION, BYTES).await.unwrap(), bytes);
    }
}

#[tokio::test]
async fn unanchored_preparing_starts_without_a_move_or_an_external_write() {
    let (_root, store) = fixture();
    store
        .create_verified_bytes("fleet/stopped-moves/epoch_1/epoch", EPOCH.as_bytes())
        .await
        .unwrap();
    let mut r = staged(true, false);
    r.stopped_move_decisions.clear();
    verify_startup(Some(EPOCH), Some(&store), &mut r, |_| {
        panic!("no new writer")
    })
    .await
    .unwrap();
    assert_pending(&r);
    assert_eq!(
        store.list("fleet/stopped-moves/epoch_1").await.unwrap(),
        ["fleet/stopped-moves/epoch_1/epoch"]
    );
}
