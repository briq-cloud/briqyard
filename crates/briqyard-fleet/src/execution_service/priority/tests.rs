use super::*;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::time::{sleep, timeout};

type Log = Arc<StdMutex<Vec<&'static str>>>;
type Shared = Arc<Prioritised<Log>>;

fn shared(defer: Option<Duration>) -> (Shared, Log) {
    let log = Log::default();
    (Arc::new(Prioritised::new(log.clone(), defer)), log)
}

/// One step: admit as `class`, take the lock, log `name`, hold for `hold`.
fn step(
    p: &Shared,
    class: Class,
    name: &'static str,
    hold: u64,
) -> tokio::task::JoinHandle<Deferral> {
    let p = p.clone();
    tokio::spawn(async move {
        let (admission, deferral) = p.admit(class).await;
        let locked = p.lock(admission).await;
        locked.guard.lock().unwrap().push(name);
        sleep(Duration::from_millis(hold)).await;
        drop(locked);
        deferral
    })
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

fn order(log: &Log) -> Vec<&'static str> {
    log.lock().unwrap().clone()
}

#[tokio::test(start_paused = true)]
async fn an_exec_goes_ahead_of_every_grant_queued_behind_the_holder() {
    let (p, log) = shared(Some(Duration::from_secs(10)));
    let holder = step(&p, Class::Normal, "holder", 100);
    settle().await;
    let grants: Vec<_> = ["g1", "g2", "g3", "g4"]
        .into_iter()
        .map(|name| step(&p, Class::Grant, name, 10))
        .collect();
    settle().await;
    let exec = step(&p, Class::Exec, "exec", 10);
    holder.await.unwrap();
    exec.await.unwrap();
    for grant in grants {
        grant.await.unwrap();
    }
    // At most one grant, the one already in the mutex queue, stays ahead of the exec.
    assert_eq!(order(&log), ["holder", "g1", "exec", "g2", "g3", "g4"]);
    assert_eq!(p.exec_pending(), 0);
    assert_eq!(p.bound_reached(), 0);
}

#[tokio::test(start_paused = true)]
async fn grants_stay_fifo_among_themselves_and_normal_steps_are_never_deferred() {
    let (p, log) = shared(Some(Duration::from_secs(10)));
    let long_exec = step(&p, Class::Exec, "exec", 200);
    settle().await;
    let grants: Vec<_> = ["g1", "g2", "g3"]
        .into_iter()
        .map(|name| step(&p, Class::Grant, name, 1))
        .collect();
    settle().await;
    // A revoke-like step does not wait for the gate: it queues on the mutex at once.
    let (admission, deferral) = timeout(Duration::from_millis(1), p.admit(Class::Normal))
        .await
        .expect("a normal step is not held back");
    assert_eq!(deferral.wait, Duration::ZERO);
    drop(admission);
    long_exec.await.unwrap();
    for grant in grants {
        grant.await.unwrap();
    }
    assert_eq!(order(&log), ["exec", "g1", "g2", "g3"]);
}

#[tokio::test(start_paused = true)]
async fn a_normal_step_keeps_its_place_in_the_mutex_queue() {
    let (p, log) = shared(Some(Duration::from_secs(10)));
    let holder = step(&p, Class::Normal, "holder", 50);
    settle().await;
    let revoke = step(&p, Class::Normal, "revoke", 1);
    settle().await;
    let exec = step(&p, Class::Exec, "exec", 1);
    holder.await.unwrap();
    revoke.await.unwrap();
    exec.await.unwrap();
    assert_eq!(order(&log), ["holder", "revoke", "exec"]);
}

#[tokio::test(start_paused = true)]
async fn the_bound_counts_from_arrival_and_releases_grants_under_a_continuous_exec_stream() {
    let defer = Duration::from_millis(200);
    let (p, log) = shared(Some(defer));
    // Overlapping execs: one arrives every 10 ms and holds for 15 ms, so one is always pending.
    let mut execs = Vec::new();
    for i in 0..60u64 {
        let p = p.clone();
        execs.push(tokio::spawn(async move {
            sleep(Duration::from_millis(10 * i)).await;
            let (admission, _) = p.admit(Class::Exec).await;
            let locked = p.lock(admission).await;
            locked.guard.lock().unwrap().push("exec");
            sleep(Duration::from_millis(15)).await;
        }));
    }
    settle().await;
    let started = Instant::now();
    // Each grant reports when it was admitted and when it finished.
    let grants: Vec<_> = ["g1", "g2", "g3"]
        .into_iter()
        .map(|name| {
            let p = p.clone();
            tokio::spawn(async move {
                let (admission, deferral) = p.admit(Class::Grant).await;
                let admitted = started.elapsed();
                let locked = p.lock(admission).await;
                locked.guard.lock().unwrap().push(name);
                let done = started.elapsed();
                (deferral, admitted, done)
            })
        })
        .collect();
    let mut seen_grants = Vec::new();
    for grant in grants {
        seen_grants.push(grant.await.unwrap());
    }
    let (first, second, third) = (seen_grants[0], seen_grants[1], seen_grants[2]);
    // The first grant is released by the bound, counted from its arrival.
    assert!(first.0.bound_reached);
    assert_eq!(first.1, defer);
    assert_eq!((first.0.grant_depth, third.0.grant_depth), (0, 2));
    // The next grants do not wait a second bound: the instant the grant ahead is done
    // they are admitted (they then queue FIFO behind whatever execs arrived since).
    assert_eq!(second.1, first.2);
    assert_eq!(third.1, second.2);
    assert!(p.bound_reached() >= 1);
    for exec in execs {
        exec.await.unwrap();
    }
    let seen = order(&log);
    let first_grant = seen.iter().position(|n| n.starts_with('g')).unwrap();
    let last_exec = seen.iter().rposition(|n| *n == "exec").unwrap();
    assert!(first_grant < last_exec, "grants were starved: {seen:?}");
}

#[tokio::test(start_paused = true)]
async fn without_a_bound_the_lock_is_plain_fifo() {
    for defer in [None, Some(Duration::ZERO)] {
        let (p, log) = shared(defer);
        let holder = step(&p, Class::Normal, "holder", 50);
        settle().await;
        let g1 = step(&p, Class::Grant, "g1", 1);
        settle().await;
        let g2 = step(&p, Class::Grant, "g2", 1);
        settle().await;
        let exec = step(&p, Class::Exec, "exec", 1);
        for h in [holder, g1, g2, exec] {
            let deferral = h.await.unwrap();
            assert_eq!(deferral.wait, Duration::ZERO);
        }
        assert_eq!(order(&log), ["holder", "g1", "g2", "exec"]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_step_leaves_no_trace_in_the_gate() {
    let (p, log) = shared(Some(Duration::from_secs(10)));
    // An exec cancelled while queued for the mutex.
    let holder = step(&p, Class::Normal, "holder", 100);
    settle().await;
    let exec = step(&p, Class::Exec, "exec", 1);
    settle().await;
    assert_eq!(p.exec_pending(), 1);
    exec.abort();
    settle().await;
    assert_eq!(p.exec_pending(), 0);
    // A grant cancelled while deferred behind a running exec, and another one behind it.
    let running = step(&p, Class::Exec, "running", 300);
    settle().await;
    let deferred = step(&p, Class::Grant, "deferred", 1);
    let behind = step(&p, Class::Grant, "behind", 1);
    settle().await;
    deferred.abort();
    behind.abort();
    settle().await;
    holder.await.unwrap();
    running.await.unwrap();
    let after = step(&p, Class::Grant, "after", 1).await.unwrap();
    assert_eq!(after.grant_depth, 0);
    assert_eq!(after.wait, Duration::ZERO);
    assert_eq!(order(&log), ["holder", "running", "after"]);
}

#[tokio::test(start_paused = true)]
async fn a_revoke_like_step_overtakes_a_grant_step_deferred_behind_an_exec() {
    let (p, log) = shared(Some(Duration::from_secs(10)));
    let running = step(&p, Class::Exec, "exec", 300);
    settle().await;
    let delegation = step(&p, Class::Grant, "delegation", 1);
    settle().await;
    let revoke = step(&p, Class::Normal, "revoke", 1);
    running.await.unwrap();
    revoke.await.unwrap();
    delegation.await.unwrap();
    // First-come first-served would put the delegation before the revoke.
    assert_eq!(order(&log), ["exec", "revoke", "delegation"]);
}
