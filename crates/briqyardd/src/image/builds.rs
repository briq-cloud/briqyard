//! The builds under way on a host, one per image key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// The builds under way, by key: a waiter clones the receiver and is woken when the
/// builder's sender drops, which happens whether the build finished or its future was
/// dropped. The receiver is taken under the lock, so a wake-up is never missed.
pub(super) type Builds = Mutex<HashMap<String, Build>>;

pub(super) struct Build {
    done: watch::Receiver<()>,
    /// How many callers still want the image.
    wanted: Arc<watch::Sender<usize>>,
}

/// One caller's wish for a build, the builder's own included, until dropped.
pub(super) struct Want(Arc<watch::Sender<usize>>);

impl Want {
    fn new(wanted: Arc<watch::Sender<usize>>) -> Self {
        wanted.send_modify(|n| *n += 1);
        Self(wanted)
    }
}

impl Drop for Want {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// A build's hold on its key, freed on drop: a build whose future is dropped half way (the
/// request that asked for it went away) never leaves later creates waiting for it.
pub(super) struct BuildSlot<'a> {
    building: &'a Builds,
    key: String,
    wanted: Arc<watch::Sender<usize>>,
    _done: watch::Sender<()>,
}

impl BuildSlot<'_> {
    /// Resolves once no caller wants the image any more.
    pub fn unwanted(&self) -> impl std::future::Future<Output = ()> {
        let mut wanted = self.wanted.subscribe();
        async move {
            let _ = wanted.wait_for(|n| *n == 0).await;
        }
    }
}

impl Drop for BuildSlot<'_> {
    // The key is freed before `_done` drops and wakes the waiters, so a woken waiter that
    // takes a turn finds it free.
    fn drop(&mut self) {
        self.building.lock().unwrap().remove(&self.key);
    }
}

pub(super) enum Turn<'a> {
    Build(BuildSlot<'a>, Want),
    Wait(watch::Receiver<()>, Want),
}

/// Takes the build of `key`, or a ticket to wait for the one under way.
pub(super) fn take<'a>(building: &'a Builds, key: &str) -> Turn<'a> {
    let mut b = building.lock().unwrap();
    if let Some(build) = b.get(key) {
        return Turn::Wait(build.done.clone(), Want::new(build.wanted.clone()));
    }
    let (tx, rx) = watch::channel(());
    let wanted = Arc::new(watch::channel(0).0);
    b.insert(
        key.to_string(),
        Build {
            done: rx,
            wanted: wanted.clone(),
        },
    );
    let want = Want::new(wanted.clone());
    Turn::Build(
        BuildSlot {
            building,
            key: key.to_string(),
            wanted,
            _done: tx,
        },
        want,
    )
}
