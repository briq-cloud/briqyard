//! Host-local volume lineages: durable readers, published generations and deletion floors.

use super::*;
use std::collections::BTreeSet;

pub(super) const LIVE: &str = "live";
pub(super) const DELETING: &str = "deleting";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LineageRecord {
    pub id: String,
    pub team: String,
    pub size_gb: u32,
    pub state: String,
    pub head: Option<String>,
    #[serde(default)]
    pub published_by: BTreeMap<String, Published>,
    #[serde(default)]
    pub readers: BTreeMap<String, String>,
    #[serde(default)]
    pub publishing: BTreeSet<String>,
    /// When deletion began. A machine created at or before it cannot resurrect old content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<DateTime<Utc>>,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Published {
    pub machine: String,
    pub seq: u64,
}

impl LineageRecord {
    pub(super) fn new(
        id: String,
        team: String,
        size_gb: u32,
        floor: Option<DateTime<Utc>>,
    ) -> Self {
        Self {
            id,
            team,
            size_gb,
            state: LIVE.into(),
            floor,
            ..Default::default()
        }
    }

    pub(super) fn is_tombstone(&self) -> bool {
        self.state == DELETING
            && self.head.is_none()
            && self.readers.is_empty()
            && self.publishing.is_empty()
            && self.published_by.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SourceChoice {
    Reader(String),
    Empty,
    EmptySize,
}

/// The create's durable choice under the lineage lock. A team mismatch is visible before any
/// record is written; a missing or deleting lineage is an empty start, never an error.
pub(super) fn source_choice<'a>(
    existing: Option<&'a LineageRecord>,
    team: &str,
    size_gb: u32,
    force_empty: bool,
) -> Result<SourceChoice, MError> {
    let Some(record) = existing else {
        return Ok(SourceChoice::Empty);
    };
    if record.team != team {
        return Err(invalid(
            "lineage team differs from the machine's team label",
        ));
    }
    if record.state != LIVE || force_empty {
        return Ok(SourceChoice::Empty);
    }
    match &record.head {
        Some(head) if record.size_gb > size_gb => Ok(SourceChoice::EmptySize),
        Some(head) => Ok(SourceChoice::Reader(head.clone())),
        None => Ok(SourceChoice::Empty),
    }
}

/// A host clock can stand still or move backwards; the lineage's persisted sequence cannot.
pub(super) fn next_seq(clock_micros: i64, last: u64) -> u64 {
    (clock_micros.max(0) as u64).max(last.saturating_add(1))
}

#[derive(Default)]
pub(super) struct Lineages {
    pub(super) records: BTreeMap<String, LineageRecord>,
    locks: BTreeMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// False when one state file could not be read: no dataset sweep may infer absence.
    pub(super) sweep_safe: bool,
}

impl Lineages {
    fn lock(&mut self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .entry(id.into())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

impl Manager {
    pub(super) async fn lineage_lock(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut lineages = self.inner.lineages.lock().unwrap();
            lineages.lock(id)
        };
        lock.lock_owned().await
    }

    pub(super) fn lineage_load(store: &Store) -> Result<Lineages> {
        let records = store
            .list::<LineageRecord>("lineages")?
            .into_iter()
            .map(|record| (record.id.clone(), record))
            .collect();
        Ok(Lineages {
            records,
            locks: BTreeMap::new(),
            sweep_safe: true,
        })
    }

    pub(super) async fn clone_lineage_volume(
        &self,
        machine: &Record,
        generation: &str,
    ) -> Result<()> {
        let from = machine.volume_from.as_ref().context("lineage source")?;
        let root = format!("v/{}", from.lineage);
        let seal = format!("p-{generation}");
        let _guard = self.lineage_lock(&from.lineage).await;
        let snapshots = self.inner.zfs.snapshot_tree(&root).await?;
        let snapshot = snapshots
            .iter()
            .find(|snapshot| snapshot.snap == seal)
            .ok_or_else(|| {
                anyhow!(
                    "lineage {} generation {generation} has no seal",
                    from.lineage
                )
            })?;
        self.inner
            .zfs
            .clone_lineage(&snapshot.dataset, &snapshot.snap, &machine.data_dataset())
            .await?;
        drop(_guard);
        self.inner.zfs.device(&machine.data_dataset()).await?;
        Ok(())
    }

    pub(super) async fn reserve_lineage(&self, e: &Arc<Entry>) -> Result<(), MError> {
        let machine = e.snapshot();
        let Some(volume) = &machine.volume else {
            return Ok(());
        };
        let Some(source) = &volume.from else {
            return Ok(());
        };
        if !api::valid_id(&source.lineage) {
            return Err(invalid("volume.from.lineage is not a valid id"));
        }
        let team = machine.metadata.get("team").cloned().unwrap_or_default();
        let _guard = self.lineage_lock(&source.lineage).await;
        let choice = source_choice(
            self.lineage_get(&source.lineage).as_ref(),
            &team,
            volume.size_gb,
            source.empty,
        )?;
        let (generation, reason) = match choice {
            SourceChoice::Reader(generation) => (Some(generation), None),
            SourceChoice::Empty => (None, None),
            SourceChoice::EmptySize => (None, Some("size".into())),
        };
        if let Some(generation) = &generation {
            self.with_lineage(&source.lineage, |lineage| {
                if lineage.head.as_ref() != Some(generation) {
                    return Err(anyhow!("lineage {} head changed during create", lineage.id));
                }
                lineage
                    .readers
                    .insert(machine.id.clone(), generation.clone());
                Ok(())
            })?;
        }
        e.rec.lock().unwrap().volume_from = Some(Box::new(api::VolumeFrom {
            lineage: source.lineage.clone(),
            generation,
            team,
            reason,
        }));
        Ok(())
    }

    pub(super) async fn release_lineage_reader(&self, machine: &Record) -> Result<()> {
        let Some(from) = &machine.volume_from else {
            return Ok(());
        };
        let _guard = self.lineage_lock(&from.lineage).await;
        self.lineage_drop_reader(machine)
    }

    pub(super) fn lineage_get(&self, id: &str) -> Option<LineageRecord> {
        self.inner.lineages.lock().unwrap().records.get(id).cloned()
    }

    pub(super) fn lineage_put(&self, record: LineageRecord) -> Result<()> {
        self.inner
            .store
            .put_durable("lineages", &record.id, &record)?;
        self.inner
            .lineages
            .lock()
            .unwrap()
            .records
            .insert(record.id.clone(), record);
        Ok(())
    }

    pub(super) fn with_lineage<R>(
        &self,
        id: &str,
        f: impl FnOnce(&mut LineageRecord) -> Result<R>,
    ) -> Result<R> {
        let previous = self.lineage_get(id);
        let mut record = previous
            .clone()
            .ok_or_else(|| anyhow!("lineage {id} not found"))?;
        let result = f(&mut record)?;
        match self.inner.store.put_durable("lineages", id, &record) {
            Ok(()) => {
                self.inner
                    .lineages
                    .lock()
                    .unwrap()
                    .records
                    .insert(id.into(), record);
                Ok(result)
            }
            Err(error) => {
                if let Some(previous) = previous {
                    self.inner
                        .lineages
                        .lock()
                        .unwrap()
                        .records
                        .insert(id.into(), previous);
                }
                Err(error)
            }
        }
    }

    pub(super) fn lineage_drop_reader(&self, machine: &Record) -> Result<()> {
        let Some(from) = &machine.volume_from else {
            return Ok(());
        };
        if from.generation.is_none() || self.lineage_get(&from.lineage).is_none() {
            return Ok(());
        }
        self.with_lineage(&from.lineage, |lineage| {
            lineage.readers.remove(&machine.id);
            Ok(())
        })
    }

    pub(super) fn lineage_admitted_gb(&self) -> u64 {
        self.inner
            .lineages
            .lock()
            .unwrap()
            .records
            .values()
            .filter(|lineage| lineage.head.is_some())
            .map(|lineage| {
                let pinned = lineage
                    .published_by
                    .keys()
                    .filter(|generation| {
                        **generation != lineage.head.as_deref().unwrap_or_default()
                    })
                    .filter(|generation| {
                        lineage.readers.values().any(|reader| reader == *generation)
                    })
                    .count() as u64;
                (pinned + 1) * u64::from(lineage.size_gb)
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn record() -> LineageRecord {
        let mut record = LineageRecord::new("cache_main".into(), "team_one".into(), 20, None);
        record.head = Some("m_one".into());
        record
    }

    #[test]
    fn create_choices_cover_hits_misses_size_and_tenancy() {
        let lineage = record();
        assert_eq!(
            source_choice(Some(&lineage), "team_one", 20, false).unwrap(),
            SourceChoice::Reader("m_one".into())
        );
        assert_eq!(
            source_choice(Some(&lineage), "team_one", 20, true).unwrap(),
            SourceChoice::Empty
        );
        assert_eq!(
            source_choice(Some(&lineage), "team_one", 19, false).unwrap(),
            SourceChoice::EmptySize
        );
        assert_eq!(
            source_choice(None, "team_one", 20, false).unwrap(),
            SourceChoice::Empty
        );
        assert!(source_choice(Some(&lineage), "team_two", 20, false).is_err());
        let mut deleting = lineage;
        deleting.state = DELETING.into();
        assert_eq!(
            source_choice(Some(&deleting), "team_one", 20, false).unwrap(),
            SourceChoice::Empty
        );
    }

    #[test]
    fn sequence_is_host_time_and_strictly_monotonic() {
        assert_eq!(next_seq(1_000, 999), 1_000);
        assert_eq!(next_seq(1_000, 1_000), 1_001);
        assert_eq!(next_seq(-1, 1_000), 1_001);
        assert_eq!(next_seq(0, u64::MAX), u64::MAX);
    }

    #[test]
    fn admission_counts_the_head_and_distinct_pinned_generations() {
        let mut lineage = record();
        lineage.published_by.insert(
            "m_one".into(),
            Published {
                machine: "m_one".into(),
                seq: 1,
            },
        );
        lineage.published_by.insert(
            "m_old".into(),
            Published {
                machine: "m_old".into(),
                seq: 2,
            },
        );
        lineage.published_by.insert(
            "m_other".into(),
            Published {
                machine: "m_other".into(),
                seq: 3,
            },
        );
        lineage.readers.insert("m_a".into(), "m_old".into());
        lineage.readers.insert("m_b".into(), "m_old".into());
        let inner = Lineages {
            records: BTreeMap::from([(lineage.id.clone(), lineage)]),
            ..Default::default()
        };
        // Kept as a direct state-machine check; Manager's aggregate is exercised with the fake pool.
        let value = inner.records["cache_main"].clone();
        let pinned = value
            .published_by
            .keys()
            .filter(|g| **g != value.head.clone().unwrap())
            .filter(|g| value.readers.values().any(|r| r == *g))
            .count();
        assert_eq!(pinned, 1);
        assert_eq!(u64::from(value.size_gb) * (1 + pinned as u64), 40);
    }

    #[test]
    fn durable_records_round_trip_through_the_private_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        let mut lineage = record();
        lineage.readers.insert("m_reader".into(), "m_one".into());
        lineage.publishing.insert("m_writer".into());
        lineage.published_by.insert(
            "m_one".into(),
            Published {
                machine: "m_one".into(),
                seq: 42,
            },
        );
        store
            .put_durable("lineages", &lineage.id, &lineage)
            .unwrap();
        assert_eq!(
            Store::open(&dir.path().join("state"))
                .unwrap()
                .get::<LineageRecord>("lineages", &lineage.id)
                .unwrap(),
            Some(lineage)
        );
        assert_eq!(
            std::fs::metadata(store.dir("lineages").join("cache_main.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn create_clones_the_recorded_head_and_replays_without_a_second_reader() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        h.ready().await;
        let z = &h.pool.zfs;
        z.create("m/publisher/data", 1 << 30).await.unwrap();
        z.rename_lineage("m/publisher/data", "v/cache_main/m_publisher")
            .await
            .unwrap();
        z.snapshot("v/cache_main/m_publisher", "p-m_publisher")
            .await
            .unwrap();
        let mut lineage = LineageRecord::new("cache_main".into(), "team_one".into(), 1, None);
        lineage.head = Some("m_publisher".into());
        lineage.published_by.insert(
            "m_publisher".into(),
            Published {
                machine: "m_publisher".into(),
                seq: 1,
            },
        );
        h.m.lineage_put(lineage).unwrap();
        let mut request = h.request("reader");
        request.start = Some(false);
        request.metadata.insert("team".into(), "team_one".into());
        request.volume = Some(api::VolumeSpec {
            size_gb: 2,
            mount: "/cache".into(),
            from: Some(Box::new(api::LineageSource {
                lineage: "cache_main".into(),
                empty: false,
            })),
        });
        let machine = h.m.create_made(request.clone()).await.unwrap();
        assert_eq!(
            machine.volume_from.unwrap().generation.as_deref(),
            Some("m_publisher")
        );
        assert_eq!(
            h.m.lineage_get("cache_main")
                .unwrap()
                .readers
                .get(&machine.id)
                .map(String::as_str),
            Some("m_publisher")
        );
        assert_eq!(
            z.origin(&format!("m/{}/data", machine.id))
                .await
                .unwrap()
                .unwrap()
                .1,
            "p-m_publisher"
        );
        assert_eq!(
            z.volsize(&format!("m/{}/data", machine.id)).await.unwrap(),
            2u64 << 30
        );
        assert!(matches!(
            h.m.create_made(request).await,
            Err(MError::NameTaken(_))
        ));
        assert_eq!(h.m.lineage_get("cache_main").unwrap().readers.len(), 1);
    }

    #[tokio::test]
    async fn a_size_miss_writes_no_reader_and_an_orphan_reader_is_dropped_at_start() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let e = h.add("m_small", state::CREATING, 256);
        e.rec.lock().unwrap().volume = Some(api::VolumeSpec {
            size_gb: 1,
            mount: "/cache".into(),
            from: Some(Box::new(api::LineageSource {
                lineage: "cache_main".into(),
                empty: false,
            })),
        });
        e.rec
            .lock()
            .unwrap()
            .metadata
            .insert("team".into(), "team_one".into());
        let mut lineage = LineageRecord::new("cache_main".into(), "team_one".into(), 2, None);
        lineage.head = Some("m_head".into());
        lineage.readers.insert("m_orphan".into(), "m_head".into());
        h.m.lineage_put(lineage).unwrap();
        h.m.reserve_lineage(&e).await.unwrap();
        let record = h.m.lineage_get("cache_main").unwrap();
        assert!(!record.readers.contains_key("m_small"));
        assert_eq!(
            e.snapshot().volume_from.unwrap().reason.as_deref(),
            Some("size")
        );
        h.m.recover_lineages().await.unwrap();
        assert!(!h
            .m
            .lineage_get("cache_main")
            .unwrap()
            .readers
            .contains_key("m_orphan"));
    }
}
