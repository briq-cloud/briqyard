//! Durable idle protection for accepted execution admissions. The receipt is the
//! authority; the per-machine maximum is rebuilt before startup can run a tick.
use super::execution_fence::{ExecutionFence, GenerationSnapshot, CLOCK_UNCERTAINTY_MS};
use super::*;
use crate::store::InspectionBudget;
use briqyard_api::execution::{self, Target};
use sha2::Digest;
use std::{collections::HashSet, time::Instant};

mod pending;
mod retirement;

const KIND: &str = "execution-idle-protection";
// Store::inspect admits at most 4096 directory entries, including stray files.
const MAX_RECEIPTS: usize = 4_096;
const MAX_UNPUBLISHED: usize = MAX_RECEIPTS + 1;
const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const CLOCK_SKEW_MS: u64 = 5_000;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Receipt {
    admission: String,
    targets: Vec<Target>,
    expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_envelope_ms: Option<u64>,
}

#[derive(Default)]
pub(super) struct Protection {
    receipts: BTreeMap<String, Receipt>,
    /// When each receipt's command lifetime ends on the monotonic clock, noted at grant
    /// time (ADR 0156). A receipt read from disk has none until a start proves it past or
    /// a witness carries it. Never persisted.
    monotonic: BTreeMap<String, std::time::Instant>,
    drained_through: Option<Instant>,
    ends: HashMap<String, u64>,
    bytes: usize,
    accepted_since_sweep: usize,
    pins: pending::Pins,
    poisoned: bool,
}

pub(super) struct Retirement<'a> {
    committed_lower_ms: u64,
    live_machines: &'a dyn Fn() -> Option<HashSet<String>>,
}

impl<'a> Retirement<'a> {
    pub(super) const fn new(
        committed_lower_ms: u64,
        live_machines: &'a dyn Fn() -> Option<HashSet<String>>,
    ) -> Self {
        Self {
            committed_lower_ms,
            live_machines,
        }
    }
}

#[cfg(test)]
pub(super) const EARLY_TEST_CLOCK: Retirement<'static> = Retirement::new(1, &|| None);

impl Protection {
    pub(super) fn load(store: &Store) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        discard_unpublished_receipts(store, deadline)?;
        Self::load_committed(store, deadline)
    }

    fn load_committed(store: &Store, deadline: tokio::time::Instant) -> Result<Self> {
        let mut budget = InspectionBudget::new(deadline);
        let receipts = store.inspect::<Receipt>(KIND, &mut budget)?;
        anyhow::ensure!(
            receipts.len() <= MAX_RECEIPTS,
            "execution idle protection capacity"
        );
        let mut result = Self {
            accepted_since_sweep: receipts.len(),
            receipts,
            ..Self::default()
        };
        for (key, receipt) in &result.receipts {
            anyhow::ensure!(
                key == &receipt.admission
                    && safe_id(key)
                    && !receipt.targets.is_empty()
                    && receipt.targets.len() <= execution::MAX_RESOURCES
                    && receipt.expires_at_ms > 0
                    && receipt
                        .operation_envelope_ms
                        .is_none_or(|n| n == execution::MAX_OPERATION_MILLIS)
                    && i64::try_from(receipt.expires_at_ms)
                        .ok()
                        .and_then(DateTime::from_timestamp_millis)
                        .is_some(),
                "invalid execution idle protection receipt"
            );
            let mut names = HashSet::new();
            for target in &receipt.targets {
                anyhow::ensure!(
                    safe_id(&target.machine) && names.insert(&target.machine),
                    "invalid execution idle protection target"
                );
            }
        }
        (result.ends, result.bytes) = receipt_summary(result.receipts.values())?;
        anyhow::ensure!(
            result.bytes <= MAX_TOTAL_BYTES,
            "execution idle protection byte capacity"
        );
        Ok(result)
    }

    pub(super) fn accept(
        &mut self,
        store: &Store,
        admission: &str,
        targets: &[Target],
        expires_at_ms: u64,
        retirement: Retirement<'_>,
    ) -> Result<()> {
        anyhow::ensure!(
            !self.poisoned,
            "execution idle protection persistence unresolved"
        );
        anyhow::ensure!(
            safe_id(admission) && !targets.is_empty() && targets.len() <= execution::MAX_RESOURCES,
            "invalid execution idle protection request"
        );
        anyhow::ensure!(
            i64::try_from(expires_at_ms)
                .ok()
                .and_then(DateTime::from_timestamp_millis)
                .is_some(),
            "invalid execution idle protection deadline"
        );
        let mut receipt = Receipt {
            admission: admission.into(),
            targets: targets.to_vec(),
            expires_at_ms,
            operation_envelope_ms: None,
        };
        if let Some(old) = self.receipts.get(admission) {
            receipt.operation_envelope_ms = old.operation_envelope_ms;
            if old == &receipt {
                return Ok(());
            }
            receipt.operation_envelope_ms = None;
        }
        let bytes = serde_json::to_vec_pretty(&receipt)?.len();
        anyhow::ensure!(bytes <= 64 * 1024, "execution idle protection receipt size");
        self.sweep_if_due(store, bytes, retirement)?;
        anyhow::ensure!(
            !self.receipts.contains_key(admission),
            "execution idle protection receipt collision"
        );
        anyhow::ensure!(
            self.receipts.len() < MAX_RECEIPTS,
            "execution idle protection capacity"
        );
        anyhow::ensure!(
            !self.exceeds_byte_capacity(bytes),
            "execution idle protection byte capacity"
        );
        // One atomic durable record covers every target. An uncertain write never
        // acknowledges admission; reopening reconstructs any completed rename.
        if let Err(err) = store.put_durable(KIND, admission, &receipt) {
            self.poisoned = true;
            return Err(err);
        }
        extend_ends(&mut self.ends, &receipt);
        self.receipts.insert(admission.into(), receipt);
        self.bytes += bytes;
        self.accepted_since_sweep += 1;
        Ok(())
    }

    /// Notes where the receipt's lifetime ends on the monotonic clock; the latest end wins.
    pub(super) fn note_end(&mut self, admission: &str, end: std::time::Instant) {
        self.monotonic
            .entry(admission.into())
            .and_modify(|old| *old = (*old).max(end))
            .or_insert(end);
    }

    /// The receipt becomes renewable and its command runs until `end`, the 80 s envelope:
    /// one call, so the end a hand-over carries cannot stay at the 60 s protection's.
    pub(super) fn renew_until(
        &mut self,
        store: &Store,
        admission: &str,
        end: std::time::Instant,
    ) -> Result<()> {
        self.require_renewable(store, admission)?;
        self.note_end(admission, end);
        Ok(())
    }

    pub(super) fn handover_ready(&self) -> bool {
        !self.poisoned
    }

    /// The receipts' monotonic ends, when every receipt has one.
    pub(super) fn monotonic_ends(&self) -> Option<BTreeMap<String, std::time::Instant>> {
        self.covers(&self.monotonic).then(|| self.monotonic.clone())
    }

    /// Whether `ends` name exactly the receipts.
    pub(super) fn covers<T>(&self, ends: &BTreeMap<String, T>) -> bool {
        ends.keys().eq(self.receipts.keys())
    }

    /// Takes the ends of a witness that `covers` the receipts.
    pub(super) fn carry(&mut self, ends: BTreeMap<String, std::time::Instant>) {
        self.monotonic = ends;
    }

    /// The bytes of the durable receipts, as the witness vouches for them.
    pub(super) fn state_sha256(&self, store: &Store) -> Result<String> {
        let mut digest = sha2::Sha256::new();
        for admission in self.receipts.keys() {
            let path = store.dir(KIND).join(format!("{admission}.json"));
            let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
            digest.update((admission.len() as u64).to_be_bytes());
            digest.update(admission.as_bytes());
            digest.update((bytes.len() as u64).to_be_bytes());
            digest.update(bytes);
        }
        Ok(hex::encode(digest.finalize()))
    }

    /// Once the start's drain returned, every retained receipt is past.
    pub(super) fn settle_drained(&mut self) {
        let now = Instant::now();
        for admission in self.receipts.keys() {
            self.monotonic.entry(admission.clone()).or_insert(now);
        }
        self.drained_through = Some(now);
    }

    pub(super) fn recovery_millis(&self) -> u64 {
        self.receipts
            .values()
            .map(|r| {
                r.operation_envelope_ms
                    .unwrap_or(execution::MAX_COMMAND_SECONDS * 1000)
            })
            .max()
            .unwrap_or(0)
    }
    /// A changed retained receipt is an old-reader rejection barrier even after
    /// permanent-marker loss. Store writes schema6 before publishing this field.
    pub(super) fn require_renewable(&mut self, store: &Store, admission: &str) -> Result<()> {
        anyhow::ensure!(!self.poisoned, "execution protection unresolved");
        let old = self
            .receipts
            .get(admission)
            .context("missing initial operation protection")?;
        if old.operation_envelope_ms == Some(execution::MAX_OPERATION_MILLIS) {
            return Ok(());
        }
        let mut receipt = old.clone();
        receipt.operation_envelope_ms = Some(execution::MAX_OPERATION_MILLIS);
        let bytes = serde_json::to_vec_pretty(&receipt)?.len();
        let total = self.bytes - serde_json::to_vec_pretty(old)?.len() + bytes;
        anyhow::ensure!(
            total <= MAX_TOTAL_BYTES,
            "execution protection byte capacity"
        );
        if let Err(error) = store.put_durable(KIND, admission, &receipt) {
            self.poisoned = true;
            return Err(error);
        }
        self.receipts.insert(admission.into(), receipt);
        self.bytes = total;
        Ok(())
    }

    fn end(&self, machine: &str) -> Option<DateTime<Utc>> {
        self.ends
            .get(machine)
            .and_then(|ms| DateTime::from_timestamp_millis((*ms).try_into().ok()?))
    }
}

fn receipt_summary<'a>(
    receipts: impl Iterator<Item = &'a Receipt>,
) -> Result<(HashMap<String, u64>, usize)> {
    let mut ends = HashMap::new();
    let mut bytes = 0usize;
    for receipt in receipts {
        extend_ends(&mut ends, receipt);
        bytes = bytes
            .checked_add(serde_json::to_vec_pretty(receipt)?.len())
            .context("execution idle protection byte capacity")?;
    }
    Ok((ends, bytes))
}

fn extend_ends(ends: &mut HashMap<String, u64>, receipt: &Receipt) {
    for target in &receipt.targets {
        ends.entry(target.machine.clone())
            .and_modify(|end| *end = (*end).max(receipt.expires_at_ms))
            .or_insert(receipt.expires_at_ms);
    }
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn unpublished_receipts(store: &Store, deadline: tokio::time::Instant) -> Result<Vec<PathBuf>> {
    let dir = store.dir(KIND);
    anyhow::ensure!(
        std::fs::symlink_metadata(&dir)?.file_type().is_dir(),
        "execution idle protection requires a directory"
    );
    let mut committed = 0;
    let mut unpublished = Vec::new();
    for entry in std::fs::read_dir(&dir).with_context(|| format!("inspect {}", dir.display()))? {
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "execution idle protection preflight inspection deadline"
        );
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .context("invalid execution idle protection filename")?;
        anyhow::ensure!(
            entry.file_type()?.is_file(),
            "execution idle protection requires regular files"
        );
        if name.strip_suffix(".json.tmp").is_some_and(safe_id) {
            anyhow::ensure!(
                unpublished.len() < MAX_UNPUBLISHED,
                "execution idle protection temporary file capacity"
            );
            unpublished.push(entry.path());
        } else {
            anyhow::ensure!(
                name.strip_suffix(".json").is_some_and(safe_id),
                "invalid execution idle protection filename"
            );
            committed += 1;
            anyhow::ensure!(
                committed <= MAX_RECEIPTS,
                "execution idle protection capacity"
            );
        }
    }
    Ok(unpublished)
}

fn discard_unpublished_receipts(store: &Store, deadline: tokio::time::Instant) -> Result<()> {
    let unpublished = unpublished_receipts(store, deadline)?;
    if !unpublished.is_empty() {
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "execution idle protection preflight inspection deadline"
        );
        for path in unpublished {
            std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        }
        store.sync_dir(KIND)?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Serialize)]
pub(super) struct MaintenanceStore {
    receipts: usize,
    available_receipts: usize,
    receipt_bytes: usize,
    committed_sha256: String,
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn inspect_maintenance(store: &Store) -> Result<MaintenanceStore> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    anyhow::ensure!(
        unpublished_receipts(store, deadline)?.is_empty(),
        "unpublished execution idle protection receipts"
    );
    let state = Protection::load_committed(store, deadline)?;
    let mut hasher = sha2::Sha256::new();
    for (id, receipt) in &state.receipts {
        let bytes = serde_json::to_vec(receipt)?;
        hasher.update((id.len() as u64).to_be_bytes());
        hasher.update(id.as_bytes());
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let receipts = state.receipts.len();
    Ok(MaintenanceStore {
        receipts,
        available_receipts: MAX_RECEIPTS - receipts,
        receipt_bytes: state.bytes,
        committed_sha256: hex::encode(hasher.finalize()),
    })
}

fn commit_namespace_protection(
    fence: &mut ExecutionFence,
    store: &Store,
    snapshot: &GenerationSnapshot,
    expires_at_ms: u64,
    qualified_lower_ms: Result<u64>,
) -> Result<(u64, Instant), MError> {
    let lower_ms = qualified_lower_ms?;
    let end = fence
        .protect(store, snapshot, expires_at_ms, lower_ms)
        .map_err(|_| MError::Conflict("execution namespace protection unresolved".into()))?;
    Ok((lower_ms, end))
}

impl Manager {
    pub(super) fn persist_execution_protection(
        &self,
        snapshot: &GenerationSnapshot,
        admission: &str,
        targets: &[Target],
        expires_at_ms: u64,
    ) -> Result<Arc<()>, MError> {
        let (lower_ms, end) = {
            let mut fence = self.inner.execution_fence.lock().unwrap();
            commit_namespace_protection(
                &mut fence,
                &self.inner.store,
                snapshot,
                expires_at_ms,
                execution_mutations::execution_now_ms(),
            )?
        };
        let mut idle = self.inner.idle_protection.lock().unwrap();
        idle.accept(
            &self.inner.store,
            admission,
            targets,
            expires_at_ms,
            Retirement::new(lower_ms, &|| {
                self.inner
                    .machines
                    .try_lock()
                    .ok()
                    .map(|machines| machines.keys().cloned().collect())
            }),
        )
        .map_err(|_| MError::Conflict("execution protection persistence unresolved".into()))?;
        idle.note_end(admission, end);
        Ok(idle.pins.hold(admission))
    }

    /// The final stop decision shares the record mutex with activity registration.
    /// A refused idle stop changes neither its state nor its stop intent.
    pub(super) fn admit_stop(
        &self,
        entry: &Entry,
        why: &str,
        deadline: tokio::time::Instant,
        event: Ev,
    ) -> bool {
        entry.set_state_when(
            state::STOPPING,
            |record| {
                why != stop::IDLE
                    || (entry.in_flight.load(Relaxed) == 0
                        && self.idle_stop_allowed(record, Utc::now()))
            },
            |_| {
                *entry.stop_req.lock().unwrap() = Some(why.into());
                *entry.stop_deadline.lock().unwrap() = Some(deadline);
                Some(event)
            },
        )
    }

    pub(super) fn protected_sleeps_at(&self, r: &Record) -> Option<DateTime<Utc>> {
        let protection = self.inner.idle_protection.lock().unwrap();
        if protection.poisoned {
            return None;
        }
        let end = protection.end(&r.id);
        let at = sleeps_at(bounded_last_use(r.last_used_at, end), r.sleep_window())?;
        if end.is_some() {
            at.checked_add_signed(chrono::TimeDelta::milliseconds(CLOCK_SKEW_MS as i64))
        } else {
            Some(at)
        }
    }

    /// Idle use is a bound, not a new observation. Keep Record.last_used_at and
    /// its version untouched by protection installation.
    pub(super) fn idle_due(&self, r: &Record, now: DateTime<Utc>) -> bool {
        let protection = self.inner.idle_protection.lock().unwrap();
        if protection.poisoned {
            return false;
        }
        let end = protection.end(&r.id);
        let last = bounded_last_use(r.last_used_at, end);
        // The lower bound on wall time must have passed the protected deadline.
        let lower = if end.is_some() {
            let Some(lower) = qualified_lower() else {
                return false;
            };
            lower
        } else {
            now
        };
        idle_past(last, r.sleep_window(), lower)
    }

    pub(super) fn idle_stop_allowed(&self, r: &Record, now: DateTime<Utc>) -> bool {
        if !r.is_gateway() {
            return self.idle_due(r, now);
        }
        let protection = self.inner.idle_protection.lock().unwrap();
        if protection.poisoned {
            return false;
        }
        protection
            .end(&r.id)
            .is_none_or(|deadline| qualified_lower().is_some_and(|lower| lower > deadline))
    }
}

fn qualified_lower() -> Option<DateTime<Utc>> {
    let ms = execution::clock::ClockSample::read()?.lower_ms()?;
    DateTime::from_timestamp_millis(ms.try_into().ok()?)
}

fn bounded_last_use(
    actual: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    match (actual, end) {
        (Some(actual), Some(bound)) => Some(actual.max(bound)),
        (actual, bound) => actual.or(bound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            host: "h_test".into(),
            machine: "m_test".into(),
            namespace: "n_test".into(),
            run: "r_test".into(),
            placement: "p_test".into(),
        }
    }

    fn seed_legacy_receipts(store: &Store, count: usize) {
        for n in 0..count {
            let admission = format!("legacy_{n}");
            let path = store.dir(KIND).join(format!("{admission}.json"));
            let receipt = Receipt {
                admission,
                targets: vec![target()],
                expires_at_ms: 50_000,
                operation_envelope_ms: None,
            };
            std::fs::write(path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        }
    }

    #[test]
    fn maintenance_inspects_a_full_legacy_store_without_startup_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        seed_legacy_receipts(&store, MAX_RECEIPTS);
        let before = store.dir(KIND).join("legacy_0.json");
        let bytes = std::fs::read(&before).unwrap();
        let temp = store.dir(KIND).join("legacy_0.json.tmp");
        std::fs::write(&temp, b"incomplete").unwrap();

        let inspected = Store::existing(dir.path()).unwrap();
        assert!(inspect_maintenance(&inspected).is_err());
        assert_eq!(std::fs::read(&temp).unwrap(), b"incomplete");
        assert_eq!(std::fs::read(&before).unwrap(), bytes);

        std::fs::remove_file(temp).unwrap();
        let measured = inspect_maintenance(&inspected).unwrap();
        assert_eq!(measured.receipts, MAX_RECEIPTS);
        assert_eq!(measured.available_receipts, 0);
        assert_ne!(measured.receipt_bytes, 0);
        assert_eq!(std::fs::read(&before).unwrap(), bytes);
        assert!(!dir.path().join("does-not-exist").exists());
        assert!(Store::existing(&dir.path().join("does-not-exist")).is_err());
        assert!(!dir.path().join("does-not-exist").exists());
    }

    #[test]
    fn startup_discards_unpublished_stamp_at_the_committed_cap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        seed_legacy_receipts(&store, MAX_RECEIPTS);
        let original = store.dir(KIND).join("legacy_0.json");
        let stamp = store.dir(KIND).join("legacy_0.json.tmp");
        let original_bytes = std::fs::read(&original).unwrap();
        let mut receipt: Receipt = serde_json::from_slice(&original_bytes).unwrap();
        receipt.operation_envelope_ms = Some(execution::MAX_OPERATION_MILLIS);
        crate::assignment_compatibility::ensure_floor_at(
            dir.path(),
            crate::assignment_compatibility::Requirement::RenewableExecution,
        )
        .unwrap();
        std::fs::write(&stamp, serde_json::to_vec(&receipt).unwrap()).unwrap();
        drop(store);

        let store = Store::open(dir.path()).unwrap();
        let protection = Protection::load(&store).unwrap();
        assert_eq!(protection.receipts.len(), MAX_RECEIPTS);
        assert_eq!(protection.recovery_millis(), 60_000);
        assert_eq!(std::fs::read(original).unwrap(), original_bytes);
        assert!(!stamp.exists());

        let excess = store.dir(KIND).join("legacy_extra.json");
        std::fs::write(&excess, original_bytes).unwrap();
        assert_eq!(
            Protection::load(&store).err().unwrap().to_string(),
            "execution idle protection capacity"
        );
        std::fs::remove_file(excess).unwrap();

        let other = store.dir(KIND).join("legacy_1.json.tmp");
        for temp in [&stamp, &other] {
            std::fs::write(temp, b"").unwrap();
        }
        let mut protection = Protection::load(&store).unwrap();
        assert!(!stamp.exists() && !other.exists());
        protection.settle_drained();
        protection
            .accept(
                &store,
                "next",
                &[target()],
                70_000,
                Retirement::new(60_000, &|| Some(HashSet::from(["m_test".into()]))),
            )
            .unwrap();
        let reopened = Protection::load(&Store::open(dir.path()).unwrap()).unwrap();
        assert!(reopened.receipts.contains_key("next"));
        assert_eq!(reopened.ends["m_test"], 70_000);
    }

    #[test]
    fn startup_bounds_regular_writer_temps_separately_from_committed_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for i in 0..=MAX_UNPUBLISHED {
            std::fs::write(store.dir(KIND).join(format!("{i}.json.tmp")), []).unwrap();
        }
        assert_eq!(
            Protection::load(&store).err().unwrap().to_string(),
            "execution idle protection temporary file capacity"
        );
        assert_eq!(
            std::fs::read_dir(store.dir(KIND)).unwrap().count(),
            MAX_UNPUBLISHED + 1
        );
        std::fs::remove_file(store.dir(KIND).join("0.json.tmp")).unwrap();
        assert!(Protection::load(&store).unwrap().receipts.is_empty());
        assert_eq!(std::fs::read_dir(store.dir(KIND)).unwrap().count(), 0);
    }

    #[test]
    fn startup_discards_unpublished_new_receipt_before_the_next_durable_ack() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        seed_legacy_receipts(&store, MAX_RECEIPTS - 1);
        let temp = store.dir(KIND).join("unpublished.json.tmp");
        std::fs::write(&temp, b"{").unwrap();

        let mut protection = Protection::load(&store).unwrap();
        assert_eq!(protection.receipts.len(), MAX_RECEIPTS - 1);
        assert!(!temp.exists());
        protection
            .accept(&store, "next", &[target()], 70_000, EARLY_TEST_CLOCK)
            .unwrap();
        drop(store);

        let reopened = Protection::load(&Store::open(dir.path()).unwrap()).unwrap();
        assert_eq!(reopened.receipts.len(), MAX_RECEIPTS);
        assert!(reopened.receipts.contains_key("next"));
        assert!(!reopened.receipts.contains_key("unpublished"));
    }

    #[test]
    fn startup_validates_the_whole_directory_before_removing_temps() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let receipts = store.dir(KIND);
        let good_temp = receipts.join("unpublished.json.tmp");
        std::fs::write(&good_temp, b"").unwrap();
        for filename in ["stray", "bad.id.json.tmp", ".json", "x.json.tmp.tmp"] {
            let bad = receipts.join(filename);
            std::fs::write(&bad, b"").unwrap();
            assert!(Protection::load(&store).is_err(), "{filename}");
            assert!(good_temp.exists());
            assert!(bad.exists());
            std::fs::remove_file(bad).unwrap();
        }
        let bad = receipts.join(std::ffi::OsStr::from_bytes(b"\xff.json.tmp"));
        std::fs::write(&bad, b"").unwrap();
        assert!(Protection::load(&store).is_err());
        assert!(good_temp.exists());
        std::fs::remove_file(bad).unwrap();

        let bad = receipts.join("directory.json.tmp");
        std::fs::create_dir(&bad).unwrap();
        assert!(Protection::load(&store).is_err());
        assert!(good_temp.exists());
        assert!(bad.is_dir());
        std::fs::remove_dir(bad).unwrap();

        let external = dir.path().join("external");
        std::fs::write(&external, b"outside").unwrap();
        for filename in ["link.json.tmp", "link.json"] {
            let link = receipts.join(filename);
            std::os::unix::fs::symlink(&external, &link).unwrap();
            assert!(Protection::load(&store).is_err(), "{filename}");
            assert!(good_temp.exists());
            assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
            assert_eq!(std::fs::read(&external).unwrap(), b"outside");
            std::fs::remove_file(link).unwrap();
        }
        let bad = receipts.join("broken.json");
        std::fs::write(&bad, b"{").unwrap();
        assert!(Protection::load(&store).is_err());
        assert!(bad.exists());
    }

    #[test]
    fn startup_rejects_temp_cleanup_with_uncertain_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        std::fs::write(store.dir(KIND).join("unpublished.json.tmp"), b"").unwrap();
        store.fail_next_sync.store(true, Relaxed);
        let error = Protection::load(&store).err().unwrap();
        assert!(format!("{error:#}").contains("injected directory sync failure"));
    }

    #[test]
    fn a_drained_full_legacy_store_accepts_the_next_pinned_protection() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let target = target();
        for n in 0..4_096 {
            let admission = format!("legacy_{n}");
            let receipt = serde_json::json!({
                "admission": admission,
                "targets": [&target],
                "expires_at_ms": 50_000 + n,
            });
            std::fs::write(
                store.dir(KIND).join(format!("{admission}.json")),
                serde_json::to_vec(&receipt).unwrap(),
            )
            .unwrap();
        }
        let mut protection = Protection::load(&store).unwrap();
        assert_eq!(protection.receipts.len(), MAX_RECEIPTS);
        let snapshot = || Some(HashSet::from(["m_test".into()]));
        let target = [target];
        assert_eq!(
            protection
                .accept(
                    &store,
                    "pinned",
                    &target,
                    70_000,
                    Retirement::new(60_000, &snapshot)
                )
                .unwrap_err()
                .to_string(),
            "execution idle protection capacity"
        );
        protection.settle_drained();
        protection
            .accept(
                &store,
                "pinned",
                &target,
                70_000,
                Retirement::new(60_000, &snapshot),
            )
            .unwrap();
        let reopened = Protection::load(&store).unwrap();
        assert_eq!(reopened.ends["m_test"], 70_000);
        assert!(reopened.receipts.contains_key("pinned"));
        assert!(reopened.receipts.len() < MAX_RECEIPTS);
    }

    #[test]
    fn exact_receipt_is_idempotent_and_rebuilds_the_maximum() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut protection = Protection::load(&store).unwrap();
        let end = (Utc::now().timestamp() as u64 + 30) * 1000;
        protection
            .accept(&store, "a_one", &[target()], end, EARLY_TEST_CLOCK)
            .unwrap();
        protection
            .accept(&store, "a_one", &[target()], end, EARLY_TEST_CLOCK)
            .unwrap();
        assert!(protection
            .accept(&store, "a_one", &[target()], end + 1000, EARLY_TEST_CLOCK)
            .is_err());
        let mut changed = target();
        changed.run = "other_run".into();
        assert!(protection
            .accept(&store, "a_one", &[changed], end, EARLY_TEST_CLOCK)
            .is_err());
        protection
            .accept(&store, "a_two", &[target()], end + 1000, EARLY_TEST_CLOCK)
            .unwrap();
        let restored = Protection::load(&store).unwrap();
        assert_eq!(restored.receipts.len(), 2);
        assert_eq!(restored.ends["m_test"], end + 1000);
    }

    #[test]
    fn note_end_keeps_the_latest_and_a_loaded_receipt_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut protection = Protection::load(&store).unwrap();
        protection
            .accept(&store, "a_one", &[target()], 50_000, EARLY_TEST_CLOCK)
            .unwrap();
        assert!(protection.monotonic_ends().is_none());
        let soon = std::time::Instant::now() + Duration::from_secs(60);
        let later = soon + Duration::from_secs(20);
        protection.note_end("a_one", later);
        protection.note_end("a_one", soon);
        assert_eq!(protection.monotonic_ends().unwrap()["a_one"], later);
        let mut reopened = Protection::load(&store).unwrap();
        assert!(reopened.monotonic_ends().is_none());
        reopened.settle_drained();
        assert!(reopened.monotonic_ends().is_some());
    }

    #[test]
    fn a_renewable_receipt_carries_the_envelope_end_not_the_protection_end() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut protection = Protection::load(&store).unwrap();
        let began = std::time::Instant::now();
        protection
            .accept(&store, "operation", &[target()], 50_000, EARLY_TEST_CLOCK)
            .unwrap();
        protection.note_end("operation", began + Duration::from_secs(60));
        protection
            .renew_until(
                &store,
                "operation",
                began + Duration::from_millis(execution::MAX_OPERATION_MILLIS),
            )
            .unwrap();
        assert_eq!(
            protection.monotonic_ends().unwrap()["operation"],
            began + Duration::from_secs(80)
        );
        assert!(protection.renew_until(&store, "missing", began).is_err());
        assert!(!protection.monotonic.contains_key("missing"));
    }

    #[test]
    fn uncertain_write_poison_blocks_new_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut protection = Protection::load(&store).unwrap();
        std::fs::remove_dir(store.dir(KIND)).unwrap();
        std::fs::write(store.dir(KIND), b"unavailable").unwrap();
        let end = (Utc::now().timestamp() as u64 + 30) * 1000;
        assert!(protection
            .accept(&store, "a_one", &[target()], end, EARLY_TEST_CLOCK)
            .is_err());
        assert!(protection.poisoned);
        assert!(protection
            .accept(&store, "a_two", &[target()], end, EARLY_TEST_CLOCK)
            .is_err());
        assert!(protection.receipts.is_empty());
    }

    #[test]
    fn renewable_receipt_reconstructs_downgrade_barrier_and_full_runtime_drain() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut protection = Protection::load(&store).unwrap();
        protection
            .accept(&store, "operation", &[target()], 50_000, EARLY_TEST_CLOCK)
            .unwrap();
        assert_eq!(protection.recovery_millis(), 60_000);
        protection.require_renewable(&store, "operation").unwrap();
        protection
            .accept(&store, "operation", &[target()], 50_000, EARLY_TEST_CLOCK)
            .unwrap();
        assert_eq!(protection.recovery_millis(), 80_000);
        let bytes = std::fs::read(store.dir(KIND).join("operation.json")).unwrap();
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyReceipt {
            #[serde(rename = "admission")]
            _admission: String,
            #[serde(rename = "targets")]
            _targets: Vec<Target>,
            #[serde(rename = "expires_at_ms")]
            _expires_at_ms: u64,
        }
        assert!(serde_json::from_slice::<LegacyReceipt>(&bytes).is_err());
        std::fs::remove_file(dir.path().join("meta/required-assignment-protocol.json")).unwrap();
        assert_eq!(
            crate::assignment_compatibility::requirement(dir.path()).unwrap(),
            crate::assignment_compatibility::Requirement::RenewableExecution
        );
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(Protection::load(&store).unwrap().recovery_millis(), 80_000);
    }

    #[test]
    fn aggregate_startup_budget_refuses_before_ack() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut protection = Protection::load(&store).unwrap();
        let end = (Utc::now().timestamp() as u64 + 30) * 1000;
        let receipt = Receipt {
            admission: "a_one".into(),
            targets: vec![target()],
            expires_at_ms: end,
            operation_envelope_ms: None,
        };
        let size = serde_json::to_vec_pretty(&receipt).unwrap().len();
        protection.bytes = MAX_TOTAL_BYTES - size + 1;
        assert!(protection
            .accept(&store, "a_one", &[target()], end, EARLY_TEST_CLOCK)
            .is_err());
        assert!(!store.dir(KIND).join("a_one.json").exists());
    }
}
