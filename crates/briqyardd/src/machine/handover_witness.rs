//! The hand-over fence witness (ADR 0156). A hand-over keeps the boot, the kernel topology
//! and every command's monotonic deadline, so the next daemon can wait the true remainder of
//! the retained command lifetimes instead of ADR 0124's fixed 60 or 80 s. Everything after
//! that wait is unchanged: the wall recheck, the reconstruction, its tickets.
//!
//! The old daemon writes the witness last, with the fence and idle mutexes held until exit.
//! The next daemon reads it once, before any effect: a witness that is not exactly what the
//! old daemon vouched for is dropped and the start pays the full drain.
use super::execution_fence::{ExecutionFence, CLOCK_UNCERTAINTY_MS};
use super::idle_protection::Protection;
use super::*;
use std::time::Instant;

const FILE: &str = "handed-over-fence";
/// A witness older than this was not written by the daemon that just handed over.
const MAX_AGE: Duration = Duration::from_secs(300);

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WitnessVersion {
    #[default]
    Legacy,
    InheritedPending,
}

impl WitnessVersion {
    fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    #[serde(default, skip_serializing_if = "WitnessVersion::is_legacy")]
    version: WitnessVersion,
    boot_id: String,
    /// SHA-256 of the fence's state.json, and of the idle receipts' files.
    fence_sha256: String,
    receipts_sha256: String,
    /// CLOCK_MONOTONIC, the clock `Instant` and tokio's timers read: system-wide, so
    /// another process of the same boot reads the same values.
    written_at_ns: u64,
    protections_end_ns: BTreeMap<String, u64>,
    receipts_end_ns: BTreeMap<String, u64>,
}

/// What the witness reads and writes against, so tests choose the boot and the time. It reads
/// no execution clock: the first anchor of ADR 0124's evidence stays where it was.
struct Env {
    boot_id: String,
    /// `Instant` readings that bracket the one of CLOCK_MONOTONIC, `now_ns`. A stall between
    /// them must only move an end later: the writer converts from `before`, the reader
    /// from `after`.
    before: Instant,
    after: Instant,
    now_ns: u64,
}

impl Env {
    fn read() -> Result<Self> {
        let before = Instant::now();
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid timespec for the call to fill.
        anyhow::ensure!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0,
            "read CLOCK_MONOTONIC"
        );
        let after = Instant::now();
        Ok(Self {
            boot_id: fc::host_boot_id().context("host boot id")?,
            before,
            after,
            now_ns: u64::try_from(ts.tv_sec)? * 1_000_000_000 + u64::try_from(ts.tv_nsec)?,
        })
    }

    fn to_ns(&self, end: Instant) -> u64 {
        match end.checked_duration_since(self.before) {
            Some(ahead) => self.now_ns.saturating_add(ahead.as_nanos() as u64),
            None => self
                .now_ns
                .saturating_sub(self.before.duration_since(end).as_nanos() as u64),
        }
    }

    /// An end already past is `now`: nothing waits for it.
    fn to_instant(&self, ns: u64) -> Instant {
        self.after + Duration::from_nanos(ns.saturating_sub(self.now_ns))
    }
}

fn digests(store: &Store, idle: &Protection) -> Result<(String, String)> {
    Ok((
        ExecutionFence::state_sha256(store)?,
        idle.state_sha256(store)?,
    ))
}

/// The old daemon, after the hand-over's join: leaves what the next daemon needs, or says why
/// it does not. Called only when the hand-over held every machine, never on a stop, a crash
/// or a hand-over that ran past its bound.
fn write(
    env: &Env,
    qualified: bool,
    run_dir: &Path,
    store: &Store,
    fence: &ExecutionFence,
    idle: &Protection,
) -> Result<(), String> {
    if !qualified {
        return Err("the execution clock is not qualified".into());
    }
    let version = if fence.handover_ready() {
        WitnessVersion::Legacy
    } else if fence.can_attest_inherited_pending() {
        WitnessVersion::InheritedPending
    } else {
        return Err("the fence is poisoned or has a new pending ticket".into());
    };
    if !idle.handover_ready() {
        return Err("the fence is poisoned or has a pending ticket".into());
    }
    let (Some(protections), Some(receipts)) = (fence.monotonic_ends(), idle.monotonic_ends())
    else {
        return Err("a retained protection has no monotonic end".into());
    };
    if protections.is_empty() && receipts.is_empty() {
        return Err("nothing is retained".into());
    }
    let (fence_sha256, receipts_sha256) = digests(store, idle).map_err(|e| format!("{e:#}"))?;
    let ends = |ends: BTreeMap<String, Instant>| {
        ends.into_iter()
            .map(|(name, end)| (name, env.to_ns(end)))
            .collect()
    };
    let witness = Witness {
        version,
        boot_id: env.boot_id.clone(),
        fence_sha256,
        receipts_sha256,
        written_at_ns: env.now_ns,
        protections_end_ns: ends(protections),
        receipts_end_ns: ends(receipts),
    };
    persist(run_dir, &witness).map_err(|e| format!("{e:#}"))
}

fn persist(run_dir: &Path, witness: &Witness) -> Result<()> {
    crate::store::write_private(&run_dir.join(FILE), &serde_json::to_vec(witness)?)?;
    sync_dir(run_dir)
}

fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("sync {}", dir.display()))
}

/// The next daemon, before anything else: reads the witness once, removes it durably, and
/// when it is exactly what the old daemon vouched for, seeds the loaded state with its ends
/// and leaves the drain its remainder. Logs the decision either way.
fn consume(
    env: Result<Env>,
    run_dir: &Path,
    store: &Store,
    fence: &mut ExecutionFence,
    idle: &mut Protection,
) {
    let decision = match env {
        Ok(env) => decide(&env, run_dir, store, fence, idle, |p| {
            std::fs::remove_file(p)
        }),
        Err(e) => {
            // Whatever the reason, the file is still read once at most.
            let _ = std::fs::remove_file(run_dir.join(FILE))
                .and_then(|()| sync_dir(run_dir).map_err(std::io::Error::other));
            Err(format!("{e:#}"))
        }
    };
    match decision {
        Ok(wait) => tracing::info!(
            wait_ms = wait.as_millis() as u64,
            "hand-over fence witness accepted"
        ),
        Err(reason) => tracing::info!(reason, "hand-over fence witness not used"),
    }
}

/// The startup's execution drain (ADR 0124) with the witness read first: the fixed sleep
/// becomes the carried remainder when a witness is accepted, nothing else changes. Once the
/// drain returned every retained entry is past, so a later hand-over can carry it.
pub(super) async fn drain_at_start(
    run_dir: &Path,
    store: &Store,
    fence: &mut ExecutionFence,
    idle: &mut Protection,
    ownership_settled: bool,
) -> Result<()> {
    let env = if ownership_settled {
        Env::read()
    } else {
        Err(anyhow!("startup ownership is unresolved"))
    };
    consume(env, run_dir, store, fence, idle);
    fence.drain_at_start(idle.recovery_millis()).await?;
    if ownership_settled {
        fence.settle_drained();
        idle.settle_drained();
    }
    Ok(())
}

fn decide(
    env: &Env,
    run_dir: &Path,
    store: &Store,
    fence: &mut ExecutionFence,
    idle: &mut Protection,
    remove: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<Duration, String> {
    let path = run_dir.join(FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("no witness".into()),
        Err(e) => Err(format!("witness unreadable: {e}")),
    };
    // Consumed once: a crash after this point finds none and drains in full.
    remove(&path).map_err(|e| format!("witness could not be removed: {e}"))?;
    sync_dir(run_dir).map_err(|e| format!("{e:#}"))?;
    let witness: Witness = serde_json::from_slice(&bytes?).map_err(|_| "witness malformed")?;
    if witness.boot_id != env.boot_id {
        return Err("another boot".into());
    }
    let (fence_sha256, receipts_sha256) = digests(store, idle).map_err(|e| format!("{e:#}"))?;
    if witness.fence_sha256 != fence_sha256 {
        return Err("the fence changed since the witness".into());
    }
    if witness.receipts_sha256 != receipts_sha256 {
        return Err("the idle receipts changed since the witness".into());
    }
    if !fence.matches_handover_pending(!witness.version.is_legacy()) {
        return Err("the fence pending tickets do not match the witness".into());
    }
    match env.now_ns.checked_sub(witness.written_at_ns) {
        Some(age) if Duration::from_nanos(age) <= MAX_AGE => {}
        _ => return Err("the witness is stale".into()),
    }
    // No command outlives the renewable envelope, so a later end is not what a daemon wrote.
    let longest_ns = witness.written_at_ns.saturating_add(
        (api::execution::MAX_OPERATION_MILLIS + CLOCK_UNCERTAINTY_MS + 1) * 1_000_000,
    );
    if witness
        .protections_end_ns
        .values()
        .chain(witness.receipts_end_ns.values())
        .any(|ns| *ns > longest_ns)
    {
        return Err("the witness carries an end past the longest command envelope".into());
    }
    if !fence.covers(&witness.protections_end_ns) || !idle.covers(&witness.receipts_end_ns) {
        return Err("the witness does not cover the retained protections".into());
    }
    let release_ns = witness
        .protections_end_ns
        .values()
        .chain(witness.receipts_end_ns.values())
        .max()
        .map(|ns| ns.saturating_add((CLOCK_UNCERTAINTY_MS + 1) * 1_000_000));
    let wait = release_ns.map_or(Duration::ZERO, |ns| {
        Duration::from_nanos(ns.saturating_sub(env.now_ns))
    });
    let instants = |ends: &BTreeMap<String, u64>| {
        ends.iter()
            .map(|(name, ns)| (name.clone(), env.to_instant(*ns)))
            .collect::<BTreeMap<_, _>>()
    };
    fence.carry(instants(&witness.protections_end_ns), wait);
    idle.carry(instants(&witness.receipts_end_ns));
    Ok(wait)
}

/// Both mutexes, held until the process exits: no grant lands after the witness's digests.
pub struct HandoverFence<'a> {
    _fence: std::sync::MutexGuard<'a, ExecutionFence>,
    _idle: std::sync::MutexGuard<'a, Protection>,
}

impl Manager {
    /// The old daemon's last act of a hand-over that held every machine (ADR 0156).
    pub fn write_handover_witness(&self) -> HandoverFence<'_> {
        let fence = self.inner.execution_fence.lock().unwrap();
        let idle = self.inner.idle_protection.lock().unwrap();
        let qualified = api::execution::clock::ClockSample::read().is_some()
            && !api::execution::clock::ClockSample::refused_a_sample();
        let written = Env::read().map_err(|e| format!("{e:#}")).and_then(|env| {
            if self.recovery_fault().is_some() {
                return Err("startup recovery is unresolved".into());
            }
            write(
                &env,
                qualified,
                &self.inner.cfg.run_dir(),
                &self.inner.store,
                &fence,
                &idle,
            )
        });
        match written {
            Ok(()) => tracing::info!("hand-over fence witness written"),
            Err(reason) => tracing::info!(reason, "hand-over fence witness not written"),
        }
        HandoverFence {
            _fence: fence,
            _idle: idle,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use briqyard_api::execution::Target;

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Store,
        run_dir: PathBuf,
        fence: ExecutionFence,
        idle: Protection,
        began: Instant,
    }

    const BEGAN_NS: u64 = 1_000_000_000_000;

    fn target(machine: &str) -> Target {
        Target {
            host: "h_test".into(),
            machine: machine.into(),
            namespace: "n_test".into(),
            run: "r_test".into(),
            placement: "p_test".into(),
        }
    }

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|name| (*name).into()).collect()
    }

    /// A fence protecting one namespace for 30 s and one receipt for as long, as a grant
    /// does it.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).unwrap();
        let mut fence = ExecutionFence::load(&store).unwrap();
        let mut idle = Protection::load(&store).unwrap();
        let snapshot = fence.snapshot(&store, &names(&["a"]), 10_000).unwrap();
        let end = fence.protect(&store, &snapshot, 40_000, 10_000).unwrap();
        idle.accept(
            &store,
            "adm_one",
            &[target("m_one")],
            40_000,
            crate::machine::idle_protection::EARLY_TEST_CLOCK,
        )
        .unwrap();
        idle.note_end("adm_one", end);
        Fixture {
            _dir: dir,
            store,
            run_dir,
            fence,
            idle,
            began: Instant::now(),
        }
    }

    impl Fixture {
        fn env(&self, after: Duration) -> Env {
            Env {
                boot_id: "boot-a".into(),
                before: self.began + after,
                after: self.began + after,
                now_ns: BEGAN_NS + after.as_nanos() as u64,
            }
        }

        fn write(&self, after: Duration) -> Result<(), String> {
            write(
                &self.env(after),
                true,
                &self.run_dir,
                &self.store,
                &self.fence,
                &self.idle,
            )
        }

        /// What the next daemon holds: the same state, read from disk.
        fn reload(&mut self) {
            self.fence = ExecutionFence::load(&self.store).unwrap();
            self.idle = Protection::load(&self.store).unwrap();
        }

        fn decide(&mut self, env: &Env) -> Result<Duration, String> {
            decide(
                env,
                &self.run_dir,
                &self.store,
                &mut self.fence,
                &mut self.idle,
                |path| std::fs::remove_file(path),
            )
        }

        fn witness_path(&self) -> PathBuf {
            self.run_dir.join(FILE)
        }

        fn read(&self) -> Witness {
            serde_json::from_slice(&std::fs::read(self.witness_path()).unwrap()).unwrap()
        }

        fn carried(&self) -> bool {
            self.fence.monotonic_ends().is_some() && self.idle.monotonic_ends().is_some()
        }

        /// A witness of the state as it is now, whatever the writer's checks say.
        fn witness_of_now(&self, after: Duration) -> Witness {
            let env = self.env(after);
            Witness {
                version: WitnessVersion::Legacy,
                boot_id: env.boot_id.clone(),
                fence_sha256: ExecutionFence::state_sha256(&self.store).unwrap(),
                receipts_sha256: self.idle.state_sha256(&self.store).unwrap(),
                written_at_ns: env.now_ns,
                protections_end_ns: self
                    .fence
                    .monotonic_ends()
                    .map_or_else(BTreeMap::new, |ends| {
                        ends.into_iter().map(|(n, e)| (n, env.to_ns(e))).collect()
                    }),
                receipts_end_ns: self
                    .idle
                    .monotonic_ends()
                    .map_or_else(BTreeMap::new, |ends| {
                        ends.into_iter().map(|(n, e)| (n, env.to_ns(e))).collect()
                    }),
            }
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn accepted_witness_waits_only_the_remainder() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.reload();
        assert!(!f.carried());
        // The grant ended 30 s after it was made; 10 s later, 20 s and the margin remain.
        let wait = f.decide(&f.env(secs(10))).unwrap();
        assert!(
            wait <= Duration::from_millis(25_001) && wait > Duration::from_millis(24_900),
            "{wait:?}"
        );
        assert!(f.carried());
        assert!(!f.witness_path().exists());
    }

    #[test]
    fn accepted_witness_past_its_deadlines_waits_nothing() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.reload();
        assert_eq!(f.decide(&f.env(secs(100))).unwrap(), Duration::ZERO);
        assert!(f.carried());
    }

    fn assert_dropped(f: &mut Fixture, env: &Env, reason: &str) {
        let error = f.decide(env).unwrap_err();
        assert!(error.contains(reason), "{error}");
        assert!(!f.carried(), "a refused witness seeds nothing: {error}");
    }

    #[test]
    fn no_witness_is_the_full_drain() {
        let mut f = fixture();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "no witness");
    }

    #[test]
    fn another_boot_is_the_full_drain() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.reload();
        let mut env = f.env(secs(1));
        env.boot_id = "boot-b".into();
        assert_dropped(&mut f, &env, "another boot");
        assert!(!f.witness_path().exists());
    }

    #[test]
    fn a_protect_after_the_witness_invalidates_it() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        let snapshot = f.fence.snapshot(&f.store, &names(&["a"]), 11_000).unwrap();
        f.fence
            .protect(&f.store, &snapshot, 45_000, 11_000)
            .unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "the fence changed");
    }

    #[test]
    fn a_receipt_after_the_witness_invalidates_it() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.idle
            .accept(
                &f.store,
                "adm_two",
                &[target("m_two")],
                41_000,
                crate::machine::idle_protection::EARLY_TEST_CLOCK,
            )
            .unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "idle receipts changed");
    }

    #[test]
    fn a_pending_ticket_is_the_full_drain() {
        let mut f = fixture();
        f.fence
            .begin_mutation(
                &f.store,
                &names(&["a"]),
                execution_fence::MutationMode::Invalidate,
                11_000,
            )
            .unwrap();
        assert!(f.write(Duration::ZERO).is_err());
        let witness = f.witness_of_now(Duration::ZERO);
        persist(&f.run_dir, &witness).unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "pending tickets");
    }

    #[test]
    fn an_inherited_ticket_carries_only_time_on_each_successive_handover() {
        let mut f = fixture();
        f.fence
            .begin_mutation(
                &f.store,
                &names(&["legacy"]),
                execution_fence::MutationMode::Broaden,
                11_000,
            )
            .unwrap();
        assert!(f.write(Duration::ZERO).is_err());
        f.reload();
        let digest = ExecutionFence::state_sha256(&f.store).unwrap();
        for hop in 1..=2 {
            f.fence.settle_drained();
            f.idle.settle_drained();
            f.write(secs(100 * hop)).unwrap();
            f.reload();
            assert_eq!(
                f.decide(&f.env(secs(100 * hop + 1))).unwrap(),
                Duration::ZERO
            );
            assert_eq!(ExecutionFence::state_sha256(&f.store).unwrap(), digest);
        }
        assert!(f
            .fence
            .snapshot(&f.store, &names(&["legacy"]), 70_000)
            .is_err());
    }

    #[test]
    fn a_new_ticket_prevents_writing_until_it_finishes() {
        let mut f = fixture();
        let add = |f: &mut Fixture| {
            f.fence
                .begin_mutation(
                    &f.store,
                    &names(&["legacy"]),
                    execution_fence::MutationMode::Broaden,
                    11_000,
                )
                .unwrap()
        };
        add(&mut f);
        f.reload();
        f.fence.settle_drained();
        f.idle.settle_drained();
        let new = add(&mut f);
        assert!(f.write(secs(100)).unwrap_err().contains("new pending"));
        f.fence.finish_mutation(&f.store, &new).unwrap();
        f.write(secs(100)).unwrap();
        f.fence.poison();
        assert!(f.write(secs(101)).unwrap_err().contains("poisoned"));
    }

    #[test]
    fn the_old_witness_reader_refuses_an_inherited_pending_attestation() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct LegacyWitness {
            boot_id: String,
            fence_sha256: String,
            receipts_sha256: String,
            written_at_ns: u64,
            protections_end_ns: BTreeMap<String, u64>,
            receipts_end_ns: BTreeMap<String, u64>,
        }

        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        let original = std::fs::read(f.witness_path()).unwrap();
        assert!(serde_json::from_slice::<LegacyWitness>(&original).is_ok());
        f.fence
            .begin_mutation(
                &f.store,
                &names(&["legacy"]),
                execution_fence::MutationMode::Broaden,
                11_000,
            )
            .unwrap();
        f.reload();
        f.fence.settle_drained();
        f.idle.settle_drained();
        f.write(secs(100)).unwrap();
        let attested = std::fs::read(f.witness_path()).unwrap();
        assert!(serde_json::from_slice::<LegacyWitness>(&attested).is_err());
        f.fence
            .begin_mutation(
                &f.store,
                &names(&["added"]),
                execution_fence::MutationMode::Broaden,
                11_000,
            )
            .unwrap();
        f.reload();
        let env = f.env(secs(101));
        assert_dropped(&mut f, &env, "fence changed");
    }

    #[test]
    fn a_stale_witness_is_the_full_drain() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.reload();
        let env = f.env(MAX_AGE + secs(1));
        assert_dropped(&mut f, &env, "stale");
    }

    #[test]
    fn a_witness_from_the_future_is_the_full_drain() {
        let mut f = fixture();
        f.write(secs(50)).unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "stale");
    }

    #[test]
    fn a_witness_that_cannot_be_removed_is_not_used() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.reload();
        let env = f.env(secs(1));
        let error = decide(
            &env,
            &f.run_dir,
            &f.store,
            &mut f.fence,
            &mut f.idle,
            |_| Err(std::io::Error::other("injected")),
        )
        .unwrap_err();
        assert!(error.contains("could not be removed"), "{error}");
        assert!(!f.carried());
        assert!(f.witness_path().exists());
    }

    #[test]
    fn a_malformed_witness_is_the_full_drain() {
        let mut f = fixture();
        std::fs::write(f.witness_path(), b"{ torn").unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "malformed");
        assert!(!f.witness_path().exists());
    }

    #[test]
    fn a_witness_with_an_end_past_the_envelope_is_the_full_drain() {
        let mut f = fixture();
        let limit = BEGAN_NS + (api::execution::MAX_OPERATION_MILLIS + 5_001) * 1_000_000;
        let mut late = f.witness_of_now(Duration::ZERO);
        late.protections_end_ns.insert("a".into(), limit + 1);
        let mut last = f.witness_of_now(Duration::ZERO);
        last.protections_end_ns.insert("a".into(), limit);
        persist(&f.run_dir, &late).unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "past the longest");

        persist(&f.run_dir, &last).unwrap();
        f.reload();
        assert!(f.decide(&f.env(secs(1))).is_ok());
    }

    #[test]
    fn a_witness_that_misses_a_retained_name_is_the_full_drain() {
        let mut f = fixture();
        let mut witness = f.witness_of_now(Duration::ZERO);
        witness.receipts_end_ns.clear();
        persist(&f.run_dir, &witness).unwrap();
        f.reload();
        let env = f.env(secs(1));
        assert_dropped(&mut f, &env, "does not cover");
    }

    #[test]
    fn nothing_is_written_unless_every_condition_holds() {
        let mut f = fixture();
        let env = f.env(Duration::ZERO);
        assert!(write(&env, false, &f.run_dir, &f.store, &f.fence, &f.idle).is_err());
        assert!(!f.witness_path().exists());

        f.fence.poison();
        assert!(f.write(Duration::ZERO).is_err());
        assert!(!f.witness_path().exists());

        // A start that read its state from disk has no ends until its drain settles them.
        f.reload();
        assert!(f.write(Duration::ZERO).is_err());
        f.fence.settle_drained();
        f.idle.settle_drained();
        f.write(Duration::ZERO).unwrap();
        assert!(f.witness_path().exists());
    }

    #[test]
    fn a_witness_is_removed_even_when_the_environment_cannot_be_read() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        f.reload();
        consume(
            Err(anyhow!("no boot id")),
            &f.run_dir,
            &f.store,
            &mut f.fence,
            &mut f.idle,
        );
        assert!(!f.witness_path().exists());
        assert!(!f.carried());
    }

    /// The startup's order, on a real boot id and monotonic clock: the witness is read, the
    /// sleep is the remainder, and an unaccepted start sleeps the full 60 s.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn startup_drain_waits_the_remainder_or_the_full_sleep() {
        let mut f = fixture();
        let env = Env::read().unwrap();
        write(&env, true, &f.run_dir, &f.store, &f.fence, &f.idle).unwrap();
        f.reload();
        let start = tokio::time::Instant::now();
        let drained = drain_at_start(&f.run_dir, &f.store, &mut f.fence, &mut f.idle, true).await;
        let waited = tokio::time::Instant::now() - start;
        // The fixture's grant ended 30 s after it was made, and 5 s of margin follow.
        assert!(waited >= Duration::from_secs(29), "{waited:?}");
        assert!(waited < Duration::from_secs(40), "{waited:?}");
        assert!(!f.witness_path().exists());
        assert!(f.carried());
        let _ = drained;

        f.reload();
        let start = tokio::time::Instant::now();
        let drained = drain_at_start(&f.run_dir, &f.store, &mut f.fence, &mut f.idle, true).await;
        let waited = tokio::time::Instant::now() - start;
        assert!(waited >= Duration::from_secs(60), "{waited:?}");
        assert_eq!(drained.is_ok(), f.carried());
    }

    #[test]
    fn a_renewable_receipt_keeps_its_80_second_end_in_the_witness() {
        let mut f = fixture();
        let envelope = f.began + Duration::from_secs(80);
        f.idle.renew_until(&f.store, "adm_one", envelope).unwrap();
        f.write(Duration::ZERO).unwrap();
        let witness = f.read();
        assert_eq!(
            witness.receipts_end_ns["adm_one"],
            BEGAN_NS + 80_000_000_000
        );
        f.reload();
        let wait = f.decide(&f.env(secs(10))).unwrap();
        // 70 s of the envelope remain, and 5 s of margin: not the 25 s the 60 s protection
        // alone would leave.
        assert_eq!(wait, Duration::from_millis(75_001));
    }

    #[test]
    fn a_stall_between_the_two_clock_readings_only_moves_an_end_later() {
        let base = Instant::now();
        let stalled = Env {
            boot_id: "boot-a".into(),
            before: base,
            after: base + secs(10),
            now_ns: BEGAN_NS,
        };
        // The writer: an end 30 s after `before` is at least 30 s after the reading.
        assert_eq!(stalled.to_ns(base + secs(30)), BEGAN_NS + 30_000_000_000);
        // The reader: an end 30 s after the reading is not before 30 s after `after`.
        assert_eq!(
            stalled.to_instant(BEGAN_NS + 30_000_000_000),
            base + secs(40)
        );
        // An end already past is not moved earlier than the reading either.
        assert_eq!(stalled.to_ns(base), BEGAN_NS);
    }

    #[test]
    fn nothing_retained_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        let fence = ExecutionFence::load(&store).unwrap();
        let idle = Protection::load(&store).unwrap();
        let env = Env {
            boot_id: "boot-a".into(),
            before: Instant::now(),
            after: Instant::now(),
            now_ns: BEGAN_NS,
        };
        assert!(write(&env, true, dir.path(), &store, &fence, &idle).is_err());
        assert!(!dir.path().join(FILE).exists());
    }

    #[test]
    fn a_second_hand_over_re_emits_the_carried_ends() {
        let mut f = fixture();
        f.write(Duration::ZERO).unwrap();
        let first = f.read();
        f.reload();
        f.decide(&f.env(secs(10))).unwrap();
        // The new daemon is handed over again before anything it granted: the ends it
        // writes are the ones it carried, not ones made from the wall clock.
        f.write(secs(12)).unwrap();
        let second = f.read();
        assert_eq!(first.protections_end_ns, second.protections_end_ns);
        assert_eq!(first.receipts_end_ns, second.receipts_end_ns);
        assert_eq!(second.written_at_ns, BEGAN_NS + 12_000_000_000);
    }

    #[test]
    fn a_start_that_drained_in_full_hands_over_ends_already_past() {
        let mut f = fixture();
        f.reload();
        f.fence.settle_drained();
        f.idle.settle_drained();
        f.write(secs(1)).unwrap();
        let witness = f.read();
        let ends = witness
            .protections_end_ns
            .values()
            .chain(witness.receipts_end_ns.values());
        assert!(ends.into_iter().all(|ns| *ns <= witness.written_at_ns));
    }
}
