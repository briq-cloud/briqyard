//! One timing line per authority operation, to split the cost behind the issuer lock:
//! queueing for it, holding it, the journal commits and the host calls made meanwhile.
//! Instrumentation only: it carries no id, grant, token, key or payload, and no code
//! reads it to decide anything. Outside a measured operation every hook does nothing.
use axum::http::StatusCode;
use briqyard_api::execution::admission::CommitStats;
use std::{
    cell::Cell,
    future::Future,
    time::{Duration, Instant},
};

tokio::task_local! {
    static SPAN: Span;
}

/// What one operation has spent so far. Lives in the operation's task, so a host call
/// or a lock taken further down the same task is attributed to it.
struct Span {
    op: Cell<&'static str>,
    started: Cell<Instant>,
    locks: Cell<u32>,
    holding: Cell<u32>,
    lock_wait: Cell<Duration>,
    defer_wait: Cell<Duration>,
    defer_bound: Cell<u32>,
    grant_depth: Cell<u32>,
    lock_held: Cell<Duration>,
    commits: Cell<CommitStats>,
    rpc_locked: Cell<Duration>,
    rpc_unlocked: Cell<Duration>,
}

impl Span {
    fn new(op: &'static str) -> Self {
        Self {
            op: Cell::new(op),
            started: Cell::new(Instant::now()),
            locks: Cell::new(0),
            holding: Cell::new(0),
            lock_wait: Cell::new(Duration::ZERO),
            defer_wait: Cell::new(Duration::ZERO),
            defer_bound: Cell::new(0),
            grant_depth: Cell::new(0),
            lock_held: Cell::new(Duration::ZERO),
            commits: Cell::new(CommitStats::default()),
            rpc_locked: Cell::new(Duration::ZERO),
            rpc_unlocked: Cell::new(Duration::ZERO),
        }
    }

    /// Emits the line for what ran since the span (re)started and begins `next`.
    fn finish(&self, outcome: &'static str, next: &'static str) {
        let line = Line {
            op: self.op.replace(next),
            outcome,
            lock_count: self.locks.replace(0),
            lock_wait: self.lock_wait.replace(Duration::ZERO),
            defer_wait: self.defer_wait.replace(Duration::ZERO),
            defer_bound: self.defer_bound.replace(0),
            grant_depth: self.grant_depth.replace(0),
            lock_held: self.lock_held.replace(Duration::ZERO),
            commits: self.commits.replace(CommitStats::default()),
            rpc_locked: self.rpc_locked.replace(Duration::ZERO),
            rpc_unlocked: self.rpc_unlocked.replace(Duration::ZERO),
            total: self.started.replace(Instant::now()).elapsed(),
        };
        line.emit();
    }
}

struct Line {
    op: &'static str,
    outcome: &'static str,
    lock_count: u32,
    lock_wait: Duration,
    defer_wait: Duration,
    defer_bound: u32,
    grant_depth: u32,
    lock_held: Duration,
    commits: CommitStats,
    rpc_locked: Duration,
    rpc_unlocked: Duration,
    total: Duration,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

impl Line {
    fn emit(&self) {
        tracing::info!(
            target: "execution_authority",
            diagnostic = "execution_authority_timing",
            op = self.op,
            outcome = self.outcome,
            lock_count = self.lock_count,
            lock_wait_ms = ms(self.lock_wait),
            defer_wait_ms = ms(self.defer_wait),
            defer_bound_reached = self.defer_bound,
            grant_queue_depth = self.grant_depth,
            lock_held_ms = ms(self.lock_held),
            commit_count = self.commits.count,
            commit_ms = ms(self.commits.total),
            commit_write_ms = ms(self.commits.write),
            commit_file_fsync_ms = ms(self.commits.file_fsync),
            commit_rename_ms = ms(self.commits.rename),
            commit_dir_fsync_ms = ms(self.commits.directory_fsync),
            rpc_locked_ms = ms(self.rpc_locked),
            rpc_unlocked_ms = ms(self.rpc_unlocked),
            total_ms = ms(self.total),
            "execution authority operation"
        );
    }
}

/// The operation name of an action that takes the issuer lock or runs `exec`, `None`
/// for the actions that never wait for it.
pub(crate) fn operation(action: &str) -> Option<&'static str> {
    Some(match action {
        "register" => "register",
        "discover" => "discover",
        "ownership" => "ownership",
        "protect" => "protect",
        "delegation" => "delegation",
        "invalidate" | "invalidate_retiring" => "invalidate",
        "revoke" => "revoke",
        "observe" => "observe",
        "exec" => "exec_prepare",
        "operation_active" => "operation_active",
        "operation_protect" => "operation_protect",
        "operation_continue" => "operation_continue",
        _ => return None,
    })
}

fn class(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "bad_request",
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::CONFLICT => "conflict",
        StatusCode::UNPROCESSABLE_ENTITY => "unprocessable",
        StatusCode::INTERNAL_SERVER_ERROR => "internal",
        StatusCode::BAD_GATEWAY => "bad_gateway",
        StatusCode::SERVICE_UNAVAILABLE => "unavailable",
        StatusCode::GATEWAY_TIMEOUT => "timeout",
        _ => "error",
    }
}

/// Emits the line of a span still open when its future is dropped, so a cancelled
/// operation is still accounted for.
struct Open(bool);
impl Drop for Open {
    fn drop(&mut self) {
        if !self.0 {
            let _ = SPAN.try_with(|span| span.finish("cancelled", ""));
        }
    }
}

/// Runs `work` as the operation `op` and emits its line when it ends.
pub(crate) async fn measure<T, F>(op: &'static str, work: F) -> Result<T, StatusCode>
where
    F: Future<Output = Result<T, StatusCode>>,
{
    SPAN.scope(Span::new(op), async {
        let mut open = Open(false);
        let result = work.await;
        open.0 = true;
        let outcome = result.as_ref().map_or_else(|e| class(*e), |_| "ok");
        let _ = SPAN.try_with(|span| span.finish(outcome, ""));
        result
    })
    .await
}

/// The work so far succeeded: emits its line and carries on as `next`.
pub(crate) fn segment(next: &'static str) {
    let _ = SPAN.try_with(|span| span.finish("ok", next));
}

/// The issuer lock was acquired after waiting `waited` for it.
fn locked(waited: Duration) {
    let _ = SPAN.try_with(|span| {
        span.locks.set(span.locks.get() + 1);
        span.holding.set(span.holding.get() + 1);
        span.lock_wait.set(span.lock_wait.get() + waited);
    });
}

/// The priority gate held a request back for `deferral.wait` before it queued for the
/// issuer lock (prototype H0; all zero when the gate is off or the request was not a grant).
pub(crate) fn deferred(deferral: crate::execution_service::priority::Deferral) {
    let _ = SPAN.try_with(|span| {
        span.defer_wait.set(span.defer_wait.get() + deferral.wait);
        span.defer_bound
            .set(span.defer_bound.get() + u32::from(deferral.bound_reached));
        span.grant_depth.set(
            span.grant_depth
                .get()
                .max(u32::try_from(deferral.grant_depth).unwrap_or(u32::MAX)),
        );
    });
}

/// The issuer lock was released after `held`, with the journal commits made meanwhile.
pub(crate) fn unlocked(held: Duration, commits: CommitStats) {
    let _ = SPAN.try_with(|span| {
        span.holding.set(span.holding.get().saturating_sub(1));
        span.lock_held.set(span.lock_held.get() + held);
        let mut total = span.commits.get();
        total.add(commits);
        span.commits.set(total);
    });
}

/// A host call took `took`.
fn rpc(took: Duration) {
    let _ = SPAN.try_with(|span| {
        let sum = if span.holding.get() > 0 {
            &span.rpc_locked
        } else {
            &span.rpc_unlocked
        };
        sum.set(sum.get() + took);
    });
}

/// Time spent queued for the issuer lock, counted when this is dropped: an operation
/// cancelled while queued still reports how long it waited.
pub(crate) struct Queued {
    since: Instant,
    acquired: Option<Instant>,
}
pub(crate) fn queue() -> Queued {
    Queued {
        since: Instant::now(),
        acquired: None,
    }
}
impl Queued {
    /// The lock is now held; returns when.
    pub(crate) fn acquired(&mut self) -> Instant {
        let now = Instant::now();
        self.acquired = Some(now);
        now
    }
}
impl Drop for Queued {
    fn drop(&mut self) {
        match self.acquired {
            Some(at) => locked(at.duration_since(self.since)),
            None => {
                let waited = self.since.elapsed();
                let _ = SPAN.try_with(|span| span.lock_wait.set(span.lock_wait.get() + waited));
            }
        }
    }
}

/// Time spent in a host call, counted when this is dropped: a call cancelled mid-flight
/// still reports how long it ran.
pub(crate) struct Call(Instant);
pub(crate) fn call() -> Call {
    Call(Instant::now())
}
impl Drop for Call {
    fn drop(&mut self) {
        rpc(self.0.elapsed());
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::cell::RefCell;

    thread_local! {
        static WRITTEN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// Writes the daemon's JSON lines to the emitting thread's buffer, so tests running
    /// in parallel never see each other's lines. One global subscriber, installed once:
    /// scoped subscribers race on tracing's callsite cache across test threads.
    #[derive(Clone, Copy)]
    pub(crate) struct Captured;
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            WRITTEN.with(|written| written.borrow_mut().extend_from_slice(bytes));
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Captured {
            *self
        }
    }
    impl Captured {
        /// The `fields` of every timing line this thread logged since `capture`.
        pub(crate) fn lines(&self) -> Vec<serde_json::Value> {
            WRITTEN.with(|written| {
                String::from_utf8(written.borrow().clone())
                    .unwrap()
                    .lines()
                    .map(|line| {
                        serde_json::from_str::<serde_json::Value>(line).unwrap()["fields"].take()
                    })
                    .filter(|fields| fields["diagnostic"] == "execution_authority_timing")
                    .collect()
            })
        }
    }

    pub(crate) fn capture() -> Captured {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .json()
                    .with_target(false)
                    .with_writer(Captured)
                    .finish(),
            )
            .unwrap();
        });
        WRITTEN.with(|written| written.borrow_mut().clear());
        Captured
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn near(value: &serde_json::Value, expected_ms: f64) {
        let got = value.as_f64().unwrap();
        assert!((got - expected_ms).abs() < 1e-6, "{got} != {expected_ms}");
    }

    #[tokio::test]
    async fn a_line_carries_the_split_and_nothing_else() {
        let captured = testing::capture();
        let commits = CommitStats {
            count: 2,
            total: Duration::from_millis(9),
            write: Duration::from_millis(1),
            file_fsync: Duration::from_millis(4),
            rename: Duration::from_millis(2),
            directory_fsync: Duration::from_millis(3),
        };
        measure("register", async {
            locked(Duration::from_millis(7));
            rpc(Duration::from_millis(3));
            unlocked(Duration::from_millis(5), commits);
            rpc(Duration::from_millis(2));
            Ok::<_, StatusCode>(())
        })
        .await
        .unwrap();
        let lines = captured.lines();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        let mut keys: Vec<_> = line.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        let mut expected = [
            "commit_count",
            "commit_dir_fsync_ms",
            "commit_file_fsync_ms",
            "commit_ms",
            "commit_rename_ms",
            "commit_write_ms",
            "defer_bound_reached",
            "defer_wait_ms",
            "diagnostic",
            "grant_queue_depth",
            "lock_count",
            "lock_held_ms",
            "lock_wait_ms",
            "message",
            "op",
            "outcome",
            "rpc_locked_ms",
            "rpc_unlocked_ms",
            "total_ms",
        ];
        expected.sort();
        assert_eq!(keys, expected);
        assert_eq!(line["op"], "register");
        assert_eq!(line["outcome"], "ok");
        assert_eq!(line["lock_count"], 1);
        assert_eq!(line["commit_count"], 2);
        assert_eq!(line["defer_bound_reached"], 0);
        assert_eq!(line["grant_queue_depth"], 0);
        near(&line["defer_wait_ms"], 0.0);
        near(&line["lock_wait_ms"], 7.0);
        near(&line["lock_held_ms"], 5.0);
        near(&line["commit_ms"], 9.0);
        near(&line["commit_write_ms"], 1.0);
        near(&line["commit_file_fsync_ms"], 4.0);
        near(&line["commit_rename_ms"], 2.0);
        near(&line["commit_dir_fsync_ms"], 3.0);
        near(&line["rpc_locked_ms"], 3.0);
        near(&line["rpc_unlocked_ms"], 2.0);
        assert!(line["total_ms"].as_f64().unwrap() >= 0.0);
    }

    #[tokio::test]
    async fn a_deferral_is_reported_apart_from_the_lock_wait() {
        let captured = testing::capture();
        measure("delegation", async {
            deferred(crate::execution_service::priority::Deferral {
                wait: Duration::from_millis(40),
                bound_reached: true,
                grant_depth: 3,
            });
            locked(Duration::from_millis(7));
            unlocked(Duration::from_millis(5), CommitStats::default());
            Ok::<_, StatusCode>(())
        })
        .await
        .unwrap();
        let lines = captured.lines();
        near(&lines[0]["defer_wait_ms"], 40.0);
        near(&lines[0]["lock_wait_ms"], 7.0);
        assert_eq!(lines[0]["defer_bound_reached"], 1);
        assert_eq!(lines[0]["grant_queue_depth"], 3);
    }

    #[tokio::test]
    async fn the_outcome_is_ok_an_error_class_or_cancelled() {
        let captured = testing::capture();
        let refused = measure("revoke", async { Err::<(), _>(StatusCode::CONFLICT) }).await;
        assert_eq!(refused, Err(StatusCode::CONFLICT));
        let slow = tokio::time::timeout(
            Duration::from_millis(20),
            measure("exec_prepare", async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, StatusCode>(())
            }),
        )
        .await;
        assert!(slow.is_err());
        let lines = captured.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (lines[0]["op"].as_str(), lines[0]["outcome"].as_str()),
            (Some("revoke"), Some("conflict"))
        );
        assert_eq!(lines[1]["outcome"], "cancelled");
        near(&lines[1]["lock_wait_ms"], 0.0);
    }

    #[tokio::test]
    async fn a_segment_closes_the_line_before_it_and_starts_the_next() {
        let captured = testing::capture();
        measure("exec_prepare", async {
            locked(Duration::from_millis(1));
            unlocked(Duration::from_millis(1), CommitStats::default());
            segment("exec_dispatch");
            rpc(Duration::from_millis(4));
            segment("exec_finish");
            locked(Duration::from_millis(2));
            unlocked(Duration::from_millis(1), CommitStats::default());
            Err::<(), _>(StatusCode::BAD_GATEWAY)
        })
        .await
        .unwrap_err();
        let lines = captured.lines();
        let ops: Vec<_> = lines
            .iter()
            .map(|l| (l["op"].as_str().unwrap(), l["outcome"].as_str().unwrap()))
            .collect();
        assert_eq!(
            ops,
            [
                ("exec_prepare", "ok"),
                ("exec_dispatch", "ok"),
                ("exec_finish", "bad_gateway")
            ]
        );
        near(&lines[0]["lock_wait_ms"], 1.0);
        near(&lines[1]["rpc_unlocked_ms"], 4.0);
        near(&lines[1]["lock_wait_ms"], 0.0);
        near(&lines[2]["lock_wait_ms"], 2.0);
    }

    #[tokio::test]
    async fn a_wait_or_call_cut_short_is_still_counted_in_the_cancelled_line() {
        let captured = testing::capture();
        let slow = tokio::time::timeout(
            Duration::from_millis(40),
            measure("exec_finish", async {
                let mut queued = queue();
                tokio::time::sleep(Duration::from_secs(60)).await;
                queued.acquired();
                Ok::<_, StatusCode>(())
            }),
        )
        .await;
        assert!(slow.is_err());
        let cancelled_on_call = tokio::time::timeout(
            Duration::from_millis(40),
            measure("exec_dispatch", async {
                let _call = call();
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, StatusCode>(())
            }),
        )
        .await;
        assert!(cancelled_on_call.is_err());
        let lines = captured.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["outcome"], "cancelled");
        assert_eq!(lines[0]["lock_count"], 0);
        assert!(lines[0]["lock_wait_ms"].as_f64().unwrap() >= 30.0);
        assert_eq!(lines[1]["outcome"], "cancelled");
        assert!(lines[1]["rpc_unlocked_ms"].as_f64().unwrap() >= 30.0);
        assert_eq!(lines[1]["rpc_locked_ms"].as_f64().unwrap(), 0.0);
    }

    #[tokio::test]
    async fn hooks_outside_an_operation_do_nothing() {
        let captured = testing::capture();
        locked(Duration::from_millis(1));
        rpc(Duration::from_millis(1));
        unlocked(Duration::from_millis(1), CommitStats::default());
        segment("exec_dispatch");
        assert!(captured.lines().is_empty());
    }

    #[test]
    fn only_the_actions_that_wait_for_the_lock_are_timed() {
        for action in [
            "register",
            "discover",
            "ownership",
            "protect",
            "delegation",
            "invalidate",
            "invalidate_retiring",
            "revoke",
            "observe",
            "exec",
            "operation_active",
            "operation_protect",
            "operation_continue",
        ] {
            assert!(operation(action).is_some(), "{action}");
        }
        for action in [
            "identity",
            "capabilities",
            "authorization_clock",
            "installation_status",
            "projection",
            "projection_lookup",
            "operation_status",
            "unknown",
        ] {
            assert_eq!(operation(action), None, "{action}");
        }
    }
}
