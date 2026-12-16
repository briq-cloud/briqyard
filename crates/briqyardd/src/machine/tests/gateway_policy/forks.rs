//! Disk forks of policy-bound machines (ADR 0176): admission on the equivalence proof, the
//! private namespace, the record-only eligibility, recovery and the hand-over guard.

use super::*;
use crate::machine::policy_fork::commitment;

fn identity(namespace: &str, briq: &str) -> api::PolicyIdentity {
    api::PolicyIdentity {
        namespace: namespace.into(),
        team_id: "team_1".into(),
        briq_id: briq.into(),
    }
}

fn proof() -> api::PolicyForkProof {
    api::PolicyForkProof {
        proof_format: 1,
        policy_format: 1,
        hosts: vec!["api.example.com".into(), "b.example.org".into()],
        source: identity("t1", "bq_parent"),
        target: identity("t2", "bq_child"),
    }
}

/// Each gateway answers with the binding it was made with, as a gateway born with its own
/// identity does.
fn by_gateway(m: Manager) -> impl Fn(&str, u32) -> PolicyReply + Send + Sync {
    move |challenge, pid| {
        let bound = m
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .map(|e| e.snapshot())
            .find(|r| r.is_gateway() && r.pid == pid)
            .and_then(|r| r.gateway_policy);
        match bound {
            Some(b) => PolicyReply {
                stdout: report(challenge, &b),
                ..Default::default()
            },
            None => PolicyReply {
                code: 1,
                ..Default::default()
            },
        }
    }
}

async fn forks_harness(on: bool) -> Harness {
    harness_config(|cfg| {
        cfg.network.range = "10.64.0.0/22".into();
        cfg.network.policy_forks = on;
        cfg.capacity = crate::config::Capacity {
            memory_mb: 4096,
            vcpus: 1000,
            ..Default::default()
        };
        cfg.egress_limits = crate::config::EgressLimits {
            blocked_ports: vec![],
            new_connections_per_minute: 0,
            bandwidth_mbit: 0,
        };
    })
    .await
}

/// `t1` with the source's gateway and a stopped bound source, `t2` with the target's gateway.
async fn source_and_target(h: &Harness) -> api::Machine {
    h.ready().await;
    h.namespace("t2");
    h.helper(by_gateway(h.m.clone()));
    let p = proof();
    h.m.set_gateway("t1", bound_spec(&commitment(&p, &p.source)))
        .await
        .unwrap();
    h.m.set_gateway("t2", bound_spec(&commitment(&p, &p.target)))
        .await
        .unwrap();
    let mut source = h.bound_consumer("src", &commitment(&p, &p.source));
    source.start = Some(false);
    let source = h.m.create_made(source).await.unwrap();
    h.host.calls();
    source
}

fn fork_request(h: &Harness, source: &str, p: api::PolicyForkProof) -> api::CreateMachineRequest {
    let mut r = h.bound_consumer("child", &commitment(&p, &p.target));
    r.namespace = "t2".into();
    r.image = String::new();
    r.start = Some(false);
    r.fork = Some(api::ForkSpec {
        policy_proof: Some(Box::new(p)),
        consistency: None,
        machine_id: source.into(),
        copy: String::new(),
        snapshot: None,
    });
    r
}

/// The vectors of ADR 0176, checked against the gateway's own `EgressPolicy::parse`.
#[test]
fn golden_commitments_are_the_gateways() {
    let p = api::PolicyForkProof {
        source: identity("ns-parent", "bq_parent"),
        target: identity("ns-child", "bq_child"),
        ..proof()
    };
    assert_eq!(
        commitment(&p, &p.target).policy_digest,
        "sha256:cba7ac078c8e389c4dbbd42c6affef6f49b65ecc623db63e33c1bd23328c613d"
    );
    assert_eq!(
        commitment(&p, &p.source).policy_digest,
        "sha256:81a64af0702df7ada530cd26590f9a5c7d1a15e2f4fac8690ae25ea2eb6eb855"
    );
    let deny_all = api::PolicyForkProof {
        hosts: vec![],
        ..p.clone()
    };
    deny_all.check().unwrap();
    assert_eq!(
        commitment(&deny_all, &deny_all.target).policy_digest,
        "sha256:9a8bab45c5f72e8cd8cf955080dfc6793803f61a6c36905221a53ff7eecec051"
    );
}

#[tokio::test]
async fn a_policy_fork_is_admitted_with_its_provenance_in_the_first_record() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    let (e, how) =
        h.m.record(fork_request(&h, &source.id, proof()), None)
            .await
            .unwrap();
    assert!(matches!(how, Make::Fork(..)));
    let r = e.snapshot();
    assert!(!r.is_cold_born() && r.from_source && r.fork.is_none());
    assert!(r.policy_admissible());
    let stored = h.stored(&r.id).unwrap();
    assert_eq!(stored.state, state::CREATING);
    assert_eq!(
        stored
            .policy_fork
            .as_ref()
            .map(|o| o.source_machine.as_str()),
        Some(source.id.as_str())
    );
    let child_scope = h.m.inner.zfs.io_scope().unwrap();
    h.m.make_admitted(child_scope, &e, how).await.unwrap();
    let made = e.snapshot();
    assert_eq!(made.fork.as_ref().unwrap().machine_id, source.id);
    assert!(made.policy_admissible());
    assert!(h.m.unsupported_policy_records().is_empty());
    let view = h.m.view(&e);
    assert_eq!(view.policy_fork.unwrap().source_namespace, "t1");
    // Its start reads its own gateway back before it is reserved.
    h.m.start(&made.id, None).await.unwrap();
    let gw = h.m.gateway_of("t2").unwrap().snapshot();
    assert!(h.host.calls().iter().any(|c| c.starts_with(&format!(
        "exec {} /credential-gateway policy-status",
        gw.pid
    ))));
}

#[tokio::test]
async fn every_refusal_comes_before_any_record() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    h.namespace("t3");
    let held = h.m.inner.machines.lock().unwrap().len();
    type Edit = Box<dyn Fn(&mut api::CreateMachineRequest)>;
    let proof_edit = |f: fn(&mut api::PolicyForkProof)| -> Edit {
        Box::new(move |r: &mut api::CreateMachineRequest| {
            f(r.fork.as_mut().unwrap().policy_proof.as_mut().unwrap())
        })
    };
    let invalid_cases: Vec<(&str, Edit)> = vec![
        ("proof format", proof_edit(|p| p.proof_format = 2)),
        ("policy format", proof_edit(|p| p.policy_format = 2)),
        (
            "upper case",
            proof_edit(|p| p.hosts[0] = "API.example.com".into()),
        ),
        ("unsorted", proof_edit(|p| p.hosts.reverse())),
        ("duplicate", proof_edit(|p| p.hosts[1] = p.hosts[0].clone())),
        ("ip", proof_edit(|p| p.hosts[0] = "10.0.0.1".into())),
        (
            "identity",
            proof_edit(|p| p.target.team_id = "team 1".into()),
        ),
        (
            "memory fork",
            Box::new(|r| r.fork.as_mut().unwrap().snapshot = Some("s_a".into())),
        ),
        (
            "config copy",
            Box::new(|r| r.fork.as_mut().unwrap().copy = "config".into()),
        ),
        (
            "siblings",
            Box::new(|r| r.egress.as_mut().unwrap().siblings = true),
        ),
        (
            "no binding",
            Box::new(|r| r.egress.as_mut().unwrap().gateway_policy = None),
        ),
        (
            "via a machine",
            Box::new(|r| r.egress.as_mut().unwrap().via = Some("m_other".into())),
        ),
        (
            "clone hooks",
            Box::new(|r| r.template_build = Some("tb".into())),
        ),
    ];
    let mismatch_cases: Vec<(&str, Edit)> = vec![
        (
            "other hosts",
            proof_edit(|p| p.hosts.pop().map(drop).unwrap_or(())),
        ),
        (
            "source namespace",
            proof_edit(|p| p.source.namespace = "t9".into()),
        ),
        (
            "target briq",
            proof_edit(|p| p.target.briq_id = "bq_other".into()),
        ),
        (
            "other team",
            proof_edit(|p| p.target.team_id = "team_2".into()),
        ),
        (
            "same briq",
            proof_edit(|p| p.target.briq_id = "bq_parent".into()),
        ),
    ];
    for (label, edit) in invalid_cases {
        let mut request = fork_request(&h, &source.id, proof());
        edit(&mut request);
        let err = refused(&h, request).await;
        assert!(matches!(err, MError::Invalid(_)), "{label}: {err}");
        assert_eq!(h.m.inner.machines.lock().unwrap().len(), held, "{label}");
    }
    for (label, edit) in mismatch_cases {
        let mut request = fork_request(&h, &source.id, proof());
        edit(&mut request);
        let err = refused(&h, request).await;
        assert!(matches!(err, MError::PolicyFork(_)), "{label}: {err}");
        assert_eq!(h.m.inner.machines.lock().unwrap().len(), held, "{label}");
    }
    // The same namespace on both sides: its gateway carries the source's binding, never the
    // target's, and the proof's own rule refuses it as well.
    let mut same = proof();
    same.target.namespace = "t1".into();
    let mut request = fork_request(&h, &source.id, same);
    request.namespace = "t1".into();
    assert!(matches!(refused(&h, request).await, MError::Invalid(_)));
    // A target whose gateway carries another binding is refused by `check_egress`.
    let mut other = proof();
    other.target.namespace = "t3".into();
    h.m.set_gateway("t3", bound_spec(&binding("cd")))
        .await
        .unwrap();
    let mut request = fork_request(&h, &source.id, other);
    request.namespace = "t3".into();
    assert!(matches!(refused(&h, request).await, MError::Invalid(_)));
    // A source without a binding has nothing to prove.
    let mut plain = h.request("plain");
    plain.start = Some(false);
    let plain = h.m.create_made(plain).await.unwrap();
    let err = refused(&h, fork_request(&h, &plain.id, proof())).await;
    assert!(matches!(err, MError::PolicyFork(_)), "{err}");
}

#[tokio::test]
async fn a_host_with_policy_forks_off_refuses_new_ones() {
    let h = forks_harness(false).await;
    let source = source_and_target(&h).await;
    let err = refused(&h, fork_request(&h, &source.id, proof())).await;
    assert!(matches!(err, MError::Unsupported(_)), "{err}");
    // A bound source without a proof stays refused as before.
    let mut plain = fork_request(&h, &source.id, proof());
    plain.fork.as_mut().unwrap().policy_proof = None;
    assert!(matches!(refused(&h, plain).await, MError::Invalid(_)));
}

#[tokio::test]
async fn the_target_namespace_holds_the_child_and_its_gateway_only() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    // A peer first: the fork is refused.
    let mut peer = h.request("peer");
    peer.namespace = "t2".into();
    peer.start = Some(false);
    let peer = h.m.create_made(peer).await.unwrap();
    let err = refused(&h, fork_request(&h, &source.id, proof())).await;
    assert!(matches!(err, MError::Conflict(_)), "{err}");
    h.m.destroy(&peer.id, None).await.unwrap();
    // The child first: no peer joins, by create or by move.
    let child =
        h.m.create_made(fork_request(&h, &source.id, proof()))
            .await
            .unwrap();
    let mut late = h.request("late");
    late.namespace = "t2".into();
    assert!(matches!(refused(&h, late).await, MError::Conflict(_)));
    let mut mover = h.request("mover");
    mover.start = Some(false);
    let mover = h.m.create_made(mover).await.unwrap();
    assert!(matches!(
        h.m.move_machine(&mover.id, "t2", None).await,
        Err(MError::Conflict(_))
    ));
    // The same fork asked again is answered with the child; another one of that name is not.
    match refused(&h, fork_request(&h, &source.id, proof())).await {
        MError::NameTaken(m) => assert_eq!(m.id, child.id),
        other => panic!("{other}"),
    }
    let mut changed = proof();
    changed.target.briq_id = "bq_child_2".into();
    let err = refused(&h, fork_request(&h, &source.id, changed)).await;
    assert!(matches!(err, MError::Conflict(_)), "{err}");
}

#[tokio::test]
async fn the_source_is_checked_again_under_its_clone_lock() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    let (e, how) =
        h.m.record(fork_request(&h, &source.id, proof()), None)
            .await
            .unwrap();
    h.m.entry(&source.id).unwrap().rec.lock().unwrap().namespace = "t9".into();
    let child_scope = h.m.inner.zfs.io_scope().unwrap();
    assert!(h.m.make_admitted(child_scope, &e, how).await.is_err());
    let r = e.snapshot();
    assert_eq!(
        (r.state.as_str(), r.error_reason.as_str()),
        (state::ERROR, reason::CREATE_FAILED)
    );
    assert!(r.fork.is_none());
}

#[tokio::test]
async fn a_completed_child_survives_its_parent_and_keeps_its_egress() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    let child =
        h.m.create_made(fork_request(&h, &source.id, proof()))
            .await
            .unwrap();
    h.m.destroy(&source.id, None).await.unwrap();
    let e = h.m.entry(&child.id).unwrap();
    assert!(e.snapshot().policy_admissible());
    assert!(h.m.unsupported_policy_records().is_empty());
    // A PATCH of other fields, and of the same egress, passes; another binding does not.
    let same = api::UpdateMachineRequest {
        egress: Some(child.egress.clone()),
        metadata: Some(BTreeMap::from([("k".to_string(), "v".to_string())])),
        ..Default::default()
    };
    h.m.update(&child.id, same, None).await.unwrap();
    let mut rebind = child.egress.clone();
    rebind.gateway_policy = Some(binding("cd"));
    let rebind = api::UpdateMachineRequest {
        egress: Some(rebind),
        ..Default::default()
    };
    assert!(h.m.update(&child.id, rebind, None).await.is_err());
    // It never moves.
    h.namespace("t4");
    assert!(h.m.move_machine(&child.id, "t4", None).await.is_err());
    h.m.start(&child.id, None).await.unwrap();
    assert_eq!(e.snapshot().state, state::RUNNING);
}

/// Records with the marker are judged by the fork rule alone: whatever else they say, a
/// malformed one is withheld, never taken for a cold-born machine.
#[tokio::test]
async fn malformed_marked_records_are_withheld_and_never_taken_up_from_the_image() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    let child =
        h.m.create_made(fork_request(&h, &source.id, proof()))
            .await
            .unwrap();
    let e = h.m.entry(&child.id).unwrap();
    let good = e.snapshot();
    type Break = fn(&mut Record);
    let cases: [(&str, Break); 6] = [
        ("no from_source", |r| r.from_source = false),
        ("copied without fork", |r| r.fork = None),
        ("fork of another", |r| {
            r.fork.as_mut().unwrap().machine_id = "m_other".into()
        }),
        ("no binding", |r| r.egress.gateway_policy = None),
        ("other namespace", |r| {
            r.policy_fork.as_mut().unwrap().proof.target.namespace = "t9".into()
        }),
        ("tampered source", |r| {
            r.policy_fork.as_mut().unwrap().source_policy = binding("ef")
        }),
    ];
    for (label, broken) in cases {
        let mut r = good.clone();
        broken(&mut r);
        assert!(!r.policy_admissible(), "{label}");
        *e.rec.lock().unwrap() = r;
        assert_eq!(
            h.m.unsupported_policy_records(),
            vec![child.id.clone()],
            "{label}"
        );
    }
    *e.rec.lock().unwrap() = good;
    assert!(h.m.unsupported_policy_records().is_empty());
}

#[tokio::test]
async fn an_interrupted_marked_create_fails_and_is_never_resumed_from_its_image() {
    for from_source in [true, false] {
        let h = forks_harness(true).await;
        let source = source_and_target(&h).await;
        let (e, _) =
            h.m.record(fork_request(&h, &source.id, proof()), None)
                .await
                .unwrap();
        e.rec.lock().unwrap().from_source = from_source;
        h.pool.calls();
        h.m.recover_create(&e).await;
        let r = e.snapshot();
        assert_eq!(
            (r.state.as_str(), r.error_reason.as_str()),
            (state::ERROR, reason::CREATE_FAILED),
            "from_source {from_source}"
        );
        assert!(
            !h.pool
                .calls()
                .iter()
                .any(|c| c.contains("clone") && c.contains("images/")),
            "from_source {from_source}: taken up from its image"
        );
    }
}

/// A policy fork whose create failed before its copy, its destroy cut short after it wrote
/// `destroying`: the next daemon finishes the destroy and serves every other machine. The
/// record stays inadmissible meanwhile: it never starts again.
#[tokio::test]
async fn a_failed_fork_cut_short_in_its_destroy_is_finished_after_a_restart() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    h.namespace("t3");
    let mut other = h.request("other");
    other.namespace = "t3".into();
    let other = h.m.create_made(other).await.unwrap();
    let (e, how) =
        h.m.record(fork_request(&h, &source.id, proof()), None)
            .await
            .unwrap();
    let src = h.m.entry(&source.id).unwrap();
    src.rec.lock().unwrap().namespace = "t9".into();
    let child_scope = h.m.inner.zfs.io_scope().unwrap();
    assert!(h.m.make_admitted(child_scope, &e, how).await.is_err());
    src.rec.lock().unwrap().namespace = "t1".into();
    let child = e.snapshot().id;
    assert!(e.snapshot().fork.is_none());
    // The destroy's first write, and nothing after it.
    e.set_state(state::DESTROYING, |_| None);
    // Teardown is for a record whose provenance holds, and only that one.
    let good = e.snapshot();
    let mut broken = good.clone();
    broken.from_source = false;
    *e.rec.lock().unwrap() = broken;
    assert_eq!(h.m.unsupported_policy_records(), vec![child.clone()]);
    *e.rec.lock().unwrap() = good;
    h.m.save(&e).unwrap();
    h.m.load_backing_at_start().await.unwrap();
    assert!(h.m.recovery_fault().is_none());
    assert!(h.m.unsupported_policy_records().is_empty());
    assert!(!h.m.entry(&child).unwrap().snapshot().policy_admissible());
    h.m.recover_and_sweep_at_start().await.unwrap();
    assert!(h.m.recovery_fault().is_none());
    assert!(h.m.start(&child, None).await.is_err());
    h.m.tick().await;
    assert!(matches!(h.m.get(&child), Err(MError::NotFound)));
    assert!(h.stored(&child).is_none());
    assert_eq!(h.m.get(&other.id).unwrap().state, state::RUNNING);
    let mut next = h.request("next");
    next.namespace = "t3".into();
    h.m.create_made(next).await.unwrap();
}

#[tokio::test]
async fn startup_and_hand_over_withhold_a_marked_record_missing_from_source() {
    let h = forks_harness(true).await;
    let source = source_and_target(&h).await;
    let child =
        h.m.create_made(fork_request(&h, &source.id, proof()))
            .await
            .unwrap();
    let e = h.m.entry(&child.id).unwrap();
    let _held = h.m.hand_over().await;
    e.rec.lock().unwrap().from_source = false;
    h.m.save(&e).unwrap();
    h.host.calls();
    h.m.load_backing_at_start().await.unwrap();
    assert!(h.m.recovery_fault().is_some());
    assert_eq!(h.m.unsupported_policy_records(), vec![child.id.clone()]);
    assert!(h
        .host
        .calls()
        .iter()
        .all(|c| !c.starts_with("kill ") && !c.starts_with("recover-stopped ")));
}

#[tokio::test]
async fn a_replacement_must_keep_policy_forks_while_one_is_recorded() {
    use std::os::unix::fs::PermissionsExt;
    let h = forks_harness(true).await;
    let root = h.m.inner.cfg.state_dir();
    let dir = tempfile::tempdir().unwrap();
    let script = |name: &str, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    };
    let old = script("old", "exit 1");
    let new = script(
        "new",
        "[ \"$1\" = policy-fork-capabilities ] && printf 'policy-fork-v1\\n' || exit 1",
    );
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    let check = |exe: std::path::PathBuf| {
        let root = root.clone();
        async move {
            crate::assignment_compatibility::check_policy_fork_candidate(&root, &exe, deadline())
                .await
        }
    };
    check(old.clone()).await.unwrap();
    let source = source_and_target(&h).await;
    check(old.clone()).await.unwrap();
    let child =
        h.m.create_made(fork_request(&h, &source.id, proof()))
            .await
            .unwrap();
    assert!(check(old.clone()).await.is_err());
    check(new.clone()).await.unwrap();
    // A failed create is still a record of one.
    h.m.entry(&child.id).unwrap().rec.lock().unwrap().state = state::ERROR.into();
    h.m.save(&h.m.entry(&child.id).unwrap()).unwrap();
    assert!(check(old.clone()).await.is_err());
    // An unreadable inventory is not an empty one.
    std::fs::write(root.join("machines").join("m_broken.json"), b"{").unwrap();
    assert!(check(new).await.is_err());
}
