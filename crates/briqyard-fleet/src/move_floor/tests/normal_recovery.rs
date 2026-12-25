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
    for (id, daemon) in [("h_a", "d_a"), ("h_b", "d_b")] {
        r.hosts.insert(
            id.into(),
            HostRec {
                id: id.into(),
                tls_fingerprint: pin(daemon),
                ..Default::default()
            },
        );
    }
    r.machines.insert("m_control".into(), "h_a".into());
    let make = |daemon: &str, phase: &str| {
        json!({
            "predecessor": {"tls_fingerprint": pin(daemon)},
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

fn pin(peer: &str) -> String {
    briqyard_api::tls::fingerprint(peer.as_bytes())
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
async fn normal_decision_refuses_initial_settlement_for_a_replacement_member() {
    for (abort, owner) in [(false, "h_b"), (true, "h_a")] {
        let (_root, store) = fixture();
        let mut r = staged(abort, true);
        seed_intent(&store, &r).await;
        r.hosts.get_mut(owner).unwrap().tls_fingerprint =
            briqyard_api::tls::fingerprint(b"changed registration");
        let writes = std::cell::Cell::new(0);
        assert!(verify_startup(Some(EPOCH), Some(&store), &mut r, |_| {
            writes.set(writes.get() + 1);
            Ok(())
        })
        .await
        .is_err());
        assert_eq!(writes.get(), 0);
        assert_pending(&r);
        assert!(store
            .get_bytes_if_present(DECISION)
            .await
            .unwrap()
            .is_none());
    }
}

#[tokio::test]
async fn a_replaced_member_and_stage_cannot_change_an_anchored_intent() {
    let (_root, store) = fixture();
    let original = staged(false, true);
    seed_intent(&store, &original).await;
    let mut bytes = serde_json::to_value(original).unwrap();
    let new_pin = pin("replacement");
    bytes["hosts"]["h_b"]["tls_fingerprint"] = json!(new_pin);
    let target = &mut bytes["stopped_move_decisions"]["m_1"]["target"];
    target["predecessor"]["tls_fingerprint"] = json!(new_pin);
    target["host"]["daemon"] = json!("replacement");
    let mut replaced = serde_json::from_value(bytes).unwrap();
    assert!(
        verify_startup(Some(EPOCH), Some(&store), &mut replaced, |_| {
            panic!("never persist a stage that differs from the intent")
        })
        .await
        .is_err()
    );
    assert_pending(&replaced);
    assert!(store
        .get_bytes_if_present(DECISION)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_bound_intent_cannot_settle_against_a_legacy_terminal_fact() {
    for (abort, fact, owner) in [
        (false, Fact::Published, "h_b"),
        (true, Fact::Aborted, "h_a"),
        (false, Fact::Lost, "h_b"),
    ] {
        let (_root, store) = fixture();
        let mut r = staged(abort, true);
        seed_intent(&store, &r).await;
        r.stopped_move_decisions.clear();
        r.hosts.get_mut(owner).unwrap().tls_fingerprint = pin("replacement");
        if fact == Fact::Lost {
            r.fenced_moves.get_mut("m_1").unwrap().phase = FleetPhase::Lost;
        }
        anchor(&store, &r, fact).await;
        let checked = verify(Some(EPOCH), Some(&store), &r).await;
        let started = verify_startup(Some(EPOCH), Some(&store), &mut r, |_| {
            panic!("a mixed old and new decision must never be persisted")
        })
        .await;
        assert!(checked.is_err() && started.is_err(), "{fact:?}");
    }
}

#[tokio::test]
async fn raw_registry_rejects_duplicate_stages_before_creating_a_decision() {
    let (root, store) = fixture();
    let original = staged(false, true);
    seed_intent(&store, &original).await;
    let mut raw = serde_json::to_value(original).unwrap();
    let stage = raw
        .as_object_mut()
        .unwrap()
        .remove("stopped_move_decisions")
        .unwrap()["m_1"]
        .clone();
    let mut conflict = stage.clone();
    conflict["target"]["host"]["daemon"] = json!("d_conflict");
    let raw = serde_json::to_string(raw.as_object().unwrap()).unwrap();
    let duplicate = format!(
        "{},\"stopped_move_decisions\":{{\"m_1\":{stage},\"m_1\":{conflict}}}}}",
        raw.strip_suffix('}').unwrap()
    );
    let path = root.path().join("registry.json");
    std::fs::write(&path, duplicate).unwrap();
    let loaded = Registry::load(&path);
    assert!(loaded.is_err());
    assert!(store
        .get_bytes_if_present(DECISION)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn anchored_normal_decision_never_routes_to_a_replacement_owner() {
    for terminal in [false, true] {
        let (_root, store) = fixture();
        let mut r = staged(false, terminal);
        seed_intent(&store, &r).await;
        let anchor = install_decision(&store, &r).await;
        r.hosts.get_mut("h_b").unwrap().tls_fingerprint = pin("replacement");
        let result = verify_startup(Some(EPOCH), Some(&store), &mut r, |_| {
            panic!("a changed participant cannot trigger normalization")
        })
        .await;
        assert_eq!(result.is_ok(), terminal);
        assert_pending(&r);
        assert_eq!(
            store.get_small_bytes(DECISION, BYTES).await.unwrap(),
            anchor
        );
    }
}

#[tokio::test]
async fn an_exact_loss_anchor_cannot_substitute_a_normal_decisions_predecessor() {
    for (lost_pin, survivor_pin, survivor_daemon) in [
        (pin("unrelated registration"), pin("d_b"), "d_b"),
        (pin("d_a"), pin("unrelated registration"), "d_b"),
        (pin("d_a"), pin("d_b"), "d_other"),
    ] {
        let (_root, store) = fixture();
        let mut r = staged(false, true);
        seed_intent(&store, &r).await;
        let normal = install_decision(&store, &r).await;
        let identity = r.fenced_moves.iter().next().unwrap().identity.clone();
        r.hosts.get_mut("h_a").unwrap().tls_fingerprint = lost_pin.clone();
        let loss: LossIntent = serde_json::from_value(json!({
            "claim": {
                "acknowledge_permanent_loss": true,
                "expected_predecessor": {"tls_fingerprint": lost_pin},
                "operations": [identity]
            },
            "survivors": {
                "h_b": {
                    "url": "https://survivor.invalid",
                    "daemon": survivor_daemon,
                    "predecessor": {"tls_fingerprint": survivor_pin}
                }
            },
            "retirement_id": "1234567890abcdef1234567890abcdef"
        }))
        .unwrap();
        for fact in [LossFact::Claim, LossFact::Survivors] {
            anchor_loss(EPOCH, &store, "h_a", fact, &loss, true)
                .await
                .unwrap();
        }
        r.peer_losses.insert("h_a".into(), loss);
        let refused = verify_startup(Some(EPOCH), Some(&store), &mut r, |_| {
            panic!("never rewrite a normal decision across a conflicting loss")
        })
        .await
        .unwrap_err();
        assert!(refused.to_string().contains("participant registrations"));
        assert_pending(&r);
        assert_eq!(
            store.get_small_bytes(DECISION, BYTES).await.unwrap(),
            normal
        );
    }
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
    for staged_normal in [false, true] {
        assert_participant_loss_fenced_until_sealed(staged_normal).await;
    }
}

async fn assert_participant_loss_fenced_until_sealed(staged_normal: bool) {
    for (lost, lost_daemon, survivor, survivor_daemon, survivor_phase, derived) in [
        (
            "h_a",
            "d_a",
            "h_b",
            "d_b",
            "target_published",
            FleetPhase::Published,
        ),
        (
            "h_b",
            "d_b",
            "h_a",
            "d_a",
            "source_fenced",
            FleetPhase::Lost,
        ),
    ] {
        let (_root, store) = fixture();
        let mut r = staged(false, staged_normal);
        let identity = r.fenced_moves.iter().next().unwrap().identity.clone();
        let lost_pin = pin(lost_daemon);
        seed_intent(&store, &r).await;
        let bytes = if staged_normal {
            Some(install_decision(&store, &r).await)
        } else {
            r.stopped_move_decisions.clear();
            None
        };
        let retirement = "1234567890abcdef1234567890abcdef";
        let mut loss: LossIntent = serde_json::from_value(json!({
            "claim": {
                "acknowledge_permanent_loss": true,
                "expected_predecessor": {"tls_fingerprint": lost_pin},
                "operations": [identity],
            },
            "retirement_id": retirement,
            "survivors": {
                (survivor): {
                    "url": "https://survivor.invalid",
                    "daemon": survivor_daemon,
                    "predecessor": {"tls_fingerprint": pin(survivor_daemon)}
                }
            },
            "outcomes": [{
                "survivor": {"format": "v1", "identity": identity, "daemon": survivor_daemon, "phase": survivor_phase},
                "fleet": {"format": "v1", "identity": identity, "phase": derived},
            }],
        })).unwrap();
        for fact in [LossFact::Claim, LossFact::Survivors, LossFact::Decision] {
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
            crate::retirement::tombstone(Some(lost_pin), None, 1, retirement.into()),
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
        assert_eq!(store.get_bytes_if_present(DECISION).await.unwrap(), bytes);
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

#[tokio::test]
async fn a_refused_latest_names_the_checkpoints_a_restore_accepts() {
    use crate::backup::{checkpoint::CheckpointPhase, Backup, LATEST};

    let root = tempfile::tempdir().unwrap();
    let identity = root.path().join("identity");
    let cfg = crate::config::Config {
        state_dir: root.path().join("state"),
        stopped_move_floor_epoch: Some(EPOCH.into()),
        backup: crate::config::Backup {
            store: format!("file://{}/objects", root.path().display()),
            recipient: crate::backup::keygen(&identity).unwrap(),
            ..Default::default()
        },
        ..Default::default()
    };
    let backup = Backup::open(&cfg.backup).unwrap().unwrap();
    let store = backup.floor_store();
    let routed = staged(false, false);
    let mut preparing = routed.clone();
    preparing.stopped_move_decisions.clear();
    preparing.fenced_moves.get_mut("m_1").unwrap().phase =
        briqyard_api::move_reader::FleetPhase::Preparing;
    seed_intent(store, &routed).await;
    let evidence = "a".repeat(64);
    let checkpoint = |operation, phase, registry| {
        backup.stopped_move_checkpoint(EPOCH, operation, phase, &evidence, registry)
    };
    let before_the_move = Registry::default();
    let before = checkpoint("mv_0", CheckpointPhase::Intent, &before_the_move)
        .await
        .unwrap();
    let intent = checkpoint("mv_1", CheckpointPhase::Intent, &preparing)
        .await
        .unwrap();
    let decision = checkpoint("mv_1", CheckpointPhase::Decision, &routed)
        .await
        .unwrap();
    let state = cfg.state_dir.join("registry.json");
    let latest = |bytes: Vec<u8>| async move { store.put_bytes(LATEST, &bytes).await.unwrap() };
    let refused = || async {
        let error = crate::restore(&cfg, &state, &identity, LATEST)
            .await
            .unwrap_err();
        assert!(!state.exists());
        format!("{error:#}")
    };

    latest(store.get_bytes(&before).await.unwrap()).await;
    let error = refused().await;
    assert!(error.contains(&intent), "{error}");
    assert!(!error.contains(&before), "{error}");

    latest(store.get_bytes(&intent).await.unwrap()).await;
    install_decision(store, &routed).await;
    let error = refused().await;
    assert!(error.contains(&decision), "{error}");
    assert!(!error.contains(&intent), "{error}");
    assert_eq!(
        store.get_bytes(LATEST).await.unwrap(),
        store.get_bytes(&intent).await.unwrap()
    );

    crate::restore(&cfg, &state, &identity, &decision)
        .await
        .unwrap();
    let mut restored = Registry::load(&state).unwrap();
    verify_startup(Some(EPOCH), Some(store), &mut restored, |_| Ok(()))
        .await
        .unwrap();
    assert_single_owner(&restored, "h_b");
}
