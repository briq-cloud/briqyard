//! an optional priority class on a lock that stays one FIFO mutex.
//!
//! The protected state is still only ever touched under the single mutex, so every
//! transition keeps its atomicity and its publish-on-release. What changes is who is
//! allowed to join the mutex's queue: a `Grant` step is held back while an `Exec` step is
//! waiting or running, for at most `defer` counted from the grant's arrival, then joins
//! the queue anyway (the starvation bound). `Normal` steps never wait for the gate.
//! Without a `defer` the gate does not exist and the lock is the plain mutex.
use std::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    sync::{Mutex, MutexGuard, Notify},
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Plain FIFO: revoke, invalidate, register, renewal, everything not named below.
    Normal,
    /// exec_prepare and exec_finish: go ahead of `Grant`.
    Exec,
    /// discover, ownership, protect, delegation: yield to `Exec`, bounded.
    Grant,
}

/// What the gate did to one lock request, before the request joined the mutex queue.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Deferral {
    /// From arrival at the grant queue until the request may join the mutex queue.
    pub(crate) wait: Duration,
    /// The `defer` bound ended the wait while an exec was still pending.
    pub(crate) bound_reached: bool,
    /// Grant steps ahead on arrival: running or waiting on the grant queue.
    pub(crate) grant_depth: usize,
}

struct Gate {
    defer: Duration,
    exec_pending: AtomicUsize,
    idle: Notify,
    grants: Mutex<()>,
    grants_in_flight: AtomicUsize,
    bound_reached: AtomicU64,
}

pub(crate) struct Prioritised<T> {
    inner: Mutex<T>,
    gate: Option<Gate>,
}

pub(crate) struct ExecPending<'a>(&'a Gate);
impl Drop for ExecPending<'_> {
    fn drop(&mut self) {
        if self.0.exec_pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

pub(crate) struct GrantInFlight<'a>(&'a AtomicUsize);
impl Drop for GrantInFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Permission to join the mutex queue. Held until the mutex is released: it is dropped
/// after the guard, so an exec stays counted while it runs and a grant keeps the next
/// grant out of the mutex queue while it runs.
#[must_use]
pub(crate) enum Admission<'a> {
    Open,
    Exec(ExecPending<'a>),
    Grant {
        _turn: MutexGuard<'a, ()>,
        _count: GrantInFlight<'a>,
    },
}

/// `BRIQYARD_ISSUER_EXEC_PRIORITY_MS`: the bound in milliseconds; unset, empty, `0` or
/// not a number leaves the lock a plain FIFO mutex.
pub(crate) fn defer_from_env() -> Option<Duration> {
    let ms: u64 = std::env::var("BRIQYARD_ISSUER_EXEC_PRIORITY_MS")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (ms > 0).then(|| Duration::from_millis(ms))
}

impl<T> Prioritised<T> {
    pub(crate) fn new(value: T, defer: Option<Duration>) -> Self {
        Self {
            inner: Mutex::new(value),
            gate: defer.filter(|d| !d.is_zero()).map(|defer| Gate {
                defer,
                exec_pending: AtomicUsize::new(0),
                idle: Notify::new(),
                grants: Mutex::new(()),
                grants_in_flight: AtomicUsize::new(0),
                bound_reached: AtomicU64::new(0),
            }),
        }
    }

    /// Times a grant step was released by its bound with an exec still pending.
    #[cfg(test)]
    pub(crate) fn bound_reached(&self) -> u64 {
        self.gate
            .as_ref()
            .map_or(0, |g| g.bound_reached.load(Ordering::SeqCst))
    }

    #[cfg(test)]
    pub(crate) fn exec_pending(&self) -> usize {
        self.gate
            .as_ref()
            .map_or(0, |g| g.exec_pending.load(Ordering::SeqCst))
    }

    /// Waits as the class requires. Cancelling this future leaves no trace in the gate.
    pub(crate) async fn admit(&self, class: Class) -> (Admission<'_>, Deferral) {
        let Some(gate) = &self.gate else {
            return (Admission::Open, Deferral::default());
        };
        match class {
            Class::Normal => (Admission::Open, Deferral::default()),
            Class::Exec => {
                gate.exec_pending.fetch_add(1, Ordering::SeqCst);
                (Admission::Exec(ExecPending(gate)), Deferral::default())
            }
            Class::Grant => {
                let arrived = Instant::now();
                let grant_depth = gate.grants_in_flight.fetch_add(1, Ordering::SeqCst);
                let count = GrantInFlight(&gate.grants_in_flight);
                let turn = gate.grants.lock().await;
                let remaining = gate.defer.saturating_sub(arrived.elapsed());
                let idle = tokio::time::timeout(remaining, gate.until_no_exec())
                    .await
                    .is_ok();
                let bound_reached = !idle && gate.exec_pending.load(Ordering::SeqCst) > 0;
                if bound_reached {
                    gate.bound_reached.fetch_add(1, Ordering::SeqCst);
                    tracing::info!(
                        target: "execution_journal",
                        diagnostic = "execution_priority_bound",
                        defer_ms = gate.defer.as_millis() as u64,
                        grant_depth,
                        "grant step released by its defer bound with an exec pending"
                    );
                }
                (
                    Admission::Grant {
                        _turn: turn,
                        _count: count,
                    },
                    Deferral {
                        wait: arrived.elapsed(),
                        bound_reached,
                        grant_depth,
                    },
                )
            }
        }
    }

    pub(crate) async fn lock<'a>(&'a self, admission: Admission<'a>) -> Locked<'a, 'a, T> {
        let guard = self.inner.lock().await;
        Locked {
            guard,
            _admission: admission,
        }
    }
}

impl Gate {
    async fn until_no_exec(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.exec_pending.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// The mutex guard, then the admission: the guard is released first.
pub(crate) struct Locked<'a, 'b, T> {
    pub(crate) guard: MutexGuard<'a, T>,
    _admission: Admission<'b>,
}

#[cfg(test)]
mod tests;
