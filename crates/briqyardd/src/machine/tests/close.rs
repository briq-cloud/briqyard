//! What a clean stop does with every machine: suspends it, or says why it could not.

use super::probing::eventually;
use super::*;

impl Harness {
    /// The machines the last `host_stopped` event names, with each one's reason.
    fn left_running(&self) -> Vec<(String, String)> {
        let events = self
            .m
            .inner
            .events
            .read(0, &events::Filter::default(), 5000);
        let stopped: Vec<api::Event> = events
            .unwrap()
            .events
            .into_iter()
            .filter(|e| e.reason == reason::HOST_STOPPED)
            .collect();
        assert!(stopped.len() <= 1, "{stopped:?}");
        let Some(event) = stopped.first() else {
            return Vec::new();
        };
        assert_eq!(event.kind, "warning");
        event.data.as_ref().unwrap()["machines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["id"].as_str().unwrap().to_string(),
                    m["reason"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn a_close_that_suspends_every_machine_reports_nothing() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let a = h.m.create_made(h.request("a")).await.unwrap();
    let b = h.m.create_made(h.request("b")).await.unwrap();
    h.m.close().await;
    for id in [&a.id, &b.id] {
        assert_eq!(h.stored(id).unwrap().state, state::STOPPED);
    }
    assert!(h.left_running().is_empty());
}

#[tokio::test]
async fn a_close_names_each_machine_it_could_not_stop() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let made = h.m.create_made(h.request("made")).await.unwrap();
    h.add("m_nothing_to_stop", state::RUNNING, 256);
    h.add("m_never_up", state::STARTING, 256);
    h.m.close().await;
    assert_eq!(h.stored(&made.id).unwrap().state, state::STOPPED);
    let left = h.left_running();
    let ids: Vec<&str> = left.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["m_never_up", "m_nothing_to_stop"], "{left:?}");
    assert!(left[0].1.contains("starting"), "{left:?}");
    assert!(left[1].1.contains("no process"), "{left:?}");
}

#[tokio::test]
async fn a_close_names_the_machines_whose_assignment_it_preserves() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let machine =
        h.m.create_made(h.request("unknown-authority"))
            .await
            .unwrap();
    std::fs::write(
        h.m.inner.store.dir("unbound-requests").join("corrupt.json"),
        b"invalid",
    )
    .unwrap();
    h.m.close().await;
    let left = h.left_running();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].0, machine.id);
    assert!(left[0].1.contains("assignment"), "{left:?}");
}

/// A long operation holds one machine's lock; `close` walks the machines in no fixed order,
/// so several rounds make a close that waits on each lock in turn miss the others.
#[tokio::test]
async fn a_machine_whose_lock_is_held_does_not_keep_the_others_running() {
    for _ in 0..5 {
        let h = harness("10.64.0.0/22", 4096).await;
        h.ready().await;
        let mut ids = Vec::new();
        for name in ["a", "b", "c"] {
            ids.push(h.m.create_made(h.request(name)).await.unwrap().id);
        }
        let held = h.m.entry(&ids[0]).unwrap().lock.clone().lock_owned().await;
        let m = h.m.clone();
        let closing = tokio::spawn(async move { m.close().await });
        let others = &ids[1..];
        tokio::time::timeout(Duration::from_secs(20), async {
            eventually("the other machines suspended", || {
                others
                    .iter()
                    .all(|id| h.stored(id).unwrap().state == state::STOPPED)
            })
            .await
        })
        .await
        .expect("the machines behind a held lock stayed running");
        assert!(!closing.is_finished());
        // The shutdown's cap ends the close; what it reports is what it left.
        closing.abort();
        h.m.report_left_running();
        let left = h.left_running();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].0, ids[0]);
        assert!(left[0].1.contains("not reached"), "{left:?}");
        drop(held);
    }
}
