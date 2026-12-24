//! An interrupted suspend seen from outside: what a start and a destroy do with it.

use super::*;

#[tokio::test]
async fn an_unresumable_interrupted_suspend_ends_that_machine_alone() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let [stuck, other] = ["m_stuck", "m_other"].map(|id| {
        let e = h.add(id, state::RUNNING, 256);
        let pid = h.host.left_running(id, &h.m.inner.cfg.run_dir().join(id));
        e.rec.lock().unwrap().pid = pid;
        e
    });
    stuck.set_state(state::STOPPING, |r| {
        r.resuspend_intent = Some(stop::IDLE.into());
        None
    });
    assert_eq!(h.m.recover().await.unwrap(), (1, 1, 0));
    let r = stuck.snapshot();
    assert_eq!(
        (r.state.as_str(), r.stopped_reason.as_str(), r.pid),
        (state::STOPPED, stop::HOST, 0)
    );
    assert!(!r.suspended && r.resuspend_intent.is_none());
    assert_eq!(other.snapshot().state, state::RUNNING);
    let calls = h.host.calls();
    assert!(
        calls.contains(&"recover-stopped m_stuck".to_string()),
        "{calls:?}"
    );
}

#[tokio::test]
async fn a_pending_suspend_does_not_keep_a_machine_from_being_destroyed() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let made = h.m.create_made(h.request("pending")).await.unwrap();
    let e = h.m.entry(&made.id).unwrap();
    e.set_state(state::STOPPING, |r| {
        r.resuspend_intent = Some(stop::USER.into());
        None
    });
    h.m.destroy(&made.id, None).await.unwrap();
    assert!(h.m.entry(&made.id).is_err());
}
