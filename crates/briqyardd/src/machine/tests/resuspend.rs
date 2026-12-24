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

#[tokio::test]
async fn recovering_an_interrupted_suspend_removes_the_scratch_copy() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let e = h.add("m_scratch", state::STOPPING, 256);
    e.rec.lock().unwrap().resuspend_intent = Some(stop::IDLE.into());
    let scratch = h.m.inner.cfg.run_dir().join("m_scratch/.resuspend-diff");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(scratch.join("mem"), b"a partial copy").unwrap();
    h.m.recover().await.unwrap();
    assert!(!scratch.exists());
}

#[tokio::test]
async fn a_resume_that_never_answers_is_given_up() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.namespace("t1");
    let e = h.add("m_hung", state::STOPPING, 256);
    let dir = h.m.inner.cfg.run_dir().join("m_hung");
    let pid = h.host.left_running("m_hung", &dir);
    e.rec.lock().unwrap().resuspend_intent = Some(stop::IDLE.into());
    let io = e.disk_io.clone();
    let vm = h.m.inner.vmm.adopt("m_hung", &dir, None, pid, io).await;
    h.host.assigned_resume_hang.store(true, Relaxed);
    tokio::time::pause();
    let vm = vm.unwrap();
    let abort = h.m.abort_resuspend(&e, &vm);
    let err = tokio::time::timeout(Duration::from_secs(3600), abort)
        .await
        .expect("the resume has no bound")
        .unwrap_err();
    assert!(format!("{err:#}").contains("did not answer"), "{err:#}");
}
