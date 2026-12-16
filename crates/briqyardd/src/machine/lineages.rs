//! Host-local volume lineages: durable readers, published generations and deletion floors.

use super::*;
use std::collections::BTreeSet;

pub(super) const LIVE: &str = "live";
pub(super) const DELETING: &str = "deleting";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SourceChoice {
    Reader(String),
    Empty,
    EmptySize,
}

/// The create's durable choice under the lineage lock. Ownership is checked before an empty
/// request; a missing record means the published cache expired, and a deleted one yields an
/// empty start. The fleet's admission fence stops unadmitted nonempty creates.
pub(super) fn source_choice(
    existing: Option<&LineageRecord>,
    team: &str,
    size_gb: u32,
    force_empty: bool,
) -> Result<SourceChoice, MError> {
    if team.trim().is_empty() {
        return Err(invalid("volume.from requires a non-empty team label"));
    }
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

pub(super) struct Lineages {
    pub(super) records: BTreeMap<String, LineageRecord>,
    pub(super) pending_tidy: BTreeSet<String>,
    locks: BTreeMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// False when one state file could not be read: no dataset sweep may infer absence.
    pub(super) sweep_safe: bool,
}

impl Default for Lineages {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            pending_tidy: BTreeSet::new(),
            locks: BTreeMap::new(),
            sweep_safe: true,
        }
    }
}

impl Lineages {
    pub(super) fn load(store: &Store) -> Self {
        match Manager::lineage_load(store) {
            Ok(lineages) => lineages,
            Err(error) => {
                tracing::error!(%error, "lineage records unreadable: dataset sweep disabled");
                Self {
                    sweep_safe: false,
                    ..Default::default()
                }
            }
        }
    }
    fn lock(&mut self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .entry(id.into())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

impl Manager {
    pub(crate) fn volume_lineage_v1(&self) -> bool {
        self.inner.lineages.lock().unwrap().sweep_safe
    }

    pub(super) fn lineages_available(&self) -> Result<(), MError> {
        if self.inner.lineages.lock().unwrap().sweep_safe {
            Ok(())
        } else {
            Err(MError::Capacity("lineage state is unreadable".into()))
        }
    }

    pub(super) async fn lineage_lock(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut lineages = self.inner.lineages.lock().unwrap();
            lineages.lock(id)
        };
        lock.lock_owned().await
    }

    pub(super) fn lineage_load(store: &Store) -> Result<Lineages> {
        let records: BTreeMap<String, LineageRecord> = store
            .list::<LineageRecord>("lineages")?
            .into_iter()
            .map(|record| (record.id.clone(), record))
            .collect();
        Ok(Lineages {
            pending_tidy: records.keys().cloned().collect(),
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
        self.fit_volume(machine).await?;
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
        self.lineages_available()?;
        if !api::valid_id(&source.lineage) {
            return Err(invalid("volume.from.lineage is not a valid id"));
        }
        let team = machine.metadata.get("team").cloned().unwrap_or_default();
        let _guard = self.lineage_lock(&source.lineage).await;
        let record = self.lineage_get(&source.lineage);
        let expired = record.is_none() && !source.empty;
        let choice = source_choice(record.as_ref(), &team, volume.size_gb, source.empty)?;
        let (generation, reason) = match choice {
            SourceChoice::Reader(generation) => (Some(generation), None),
            SourceChoice::Empty => (None, expired.then(|| "expired".into())),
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
        if !self.inner.lineages.lock().unwrap().sweep_safe {
            return Ok(());
        }
        let _guard = self.lineage_lock(&from.lineage).await;
        self.lineage_drop_reader(machine)
    }

    pub(super) fn lineage_get(&self, id: &str) -> Option<LineageRecord> {
        self.inner.lineages.lock().unwrap().records.get(id).cloned()
    }

    pub(super) fn lineage_put(&self, record: LineageRecord) -> Result<()> {
        self.lineages_available()?;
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
        self.lineages_available()?;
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
            source_choice(None, "team_one", 20, false).unwrap(),
            SourceChoice::Empty
        );
        assert_eq!(
            source_choice(Some(&lineage), "team_one", 19, false).unwrap(),
            SourceChoice::EmptySize
        );
        assert_eq!(
            source_choice(None, "team_one", 20, true).unwrap(),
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
        lineage.publishing.insert("m_orphan_publisher".into());
        h.m.lineage_put(lineage).unwrap();
        h.m.reserve_lineage(&e).await.unwrap();
        let record = h.m.lineage_get("cache_main").unwrap();
        assert!(!record.readers.contains_key("m_small"));
        assert_eq!(
            e.snapshot().volume_from.unwrap().reason.as_deref(),
            Some("size")
        );
        h.m.recover_lineages().await;
        assert!(!h
            .m
            .lineage_get("cache_main")
            .unwrap()
            .readers
            .contains_key("m_orphan"));
        assert!(h.m.lineage_get("cache_main").unwrap().publishing.is_empty());
    }

    #[test]
    fn a_team_mismatch_is_a_typed_invalid_request() {
        assert!(matches!(
            source_choice(Some(&record()), "other", 20, false),
            Err(MError::Invalid(_))
        ));
        assert!(source_choice(Some(&record()), "", 20, true).is_err());
    }

    #[tokio::test]
    async fn unavailable_lineage_state_refuses_only_lineage_operations() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        h.ready().await;
        let mut request = h.request("lineage");
        request.start = Some(false);
        request.volume = Some(api::VolumeSpec {
            size_gb: 1,
            mount: "/cache".into(),
            from: Some(Box::new(api::LineageSource {
                lineage: "cache_main".into(),
                empty: true,
            })),
        });
        h.m.inner.lineages.lock().unwrap().sweep_safe = false;
        assert!(matches!(
            h.m.create_made(request).await,
            Err(MError::Capacity(_))
        ));
        assert!(h.m.lineage_get("cache_main").is_none());
        assert!(h.m.list_lineages(None).await.is_err());
        let ordinary = h.m.create_made(h.request("ordinary")).await.unwrap();
        h.m.destroy_machine(&ordinary.id, None).await.unwrap();
    }

    #[tokio::test]
    async fn lineage_sources_refuse_other_disk_origins_and_backup_policies() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        #[derive(Clone, Copy)]
        enum Extra {
            Fork,
            Snapshot,
            Restore,
            Seed,
            Template,
            Backup,
        }
        for extra in [
            Extra::Fork,
            Extra::Snapshot,
            Extra::Restore,
            Extra::Seed,
            Extra::Template,
            Extra::Backup,
        ] {
            let mut r = h.request("invalid");
            r.volume = Some(api::VolumeSpec {
                size_gb: 1,
                mount: "/cache".into(),
                from: Some(Box::new(api::LineageSource {
                    lineage: "cache_main".into(),
                    empty: false,
                })),
            });
            match extra {
                Extra::Fork | Extra::Snapshot => {
                    r.fork = Some(api::ForkSpec {
                        policy_proof: None,
                        consistency: None,
                        machine_id: "m_source".into(),
                        copy: "disk".into(),
                        snapshot: matches!(extra, Extra::Snapshot).then(|| "s_one".into()),
                    })
                }
                Extra::Restore => {
                    r.restore = Some(api::RestoreSpec {
                        machine_id: "m_source".into(),
                        backup: "latest".into(),
                    })
                }
                Extra::Seed => {
                    r.sandbox_seed = Some(api::SandboxSeed {
                        machine_id: "m_source".into(),
                        snapshot: "s_one".into(),
                        generation: "g_one".into(),
                        request_id: "req_one".into(),
                    })
                }
                Extra::Template => r.template_build = Some("template".into()),
                Extra::Backup => {
                    r.backup = Some(Some(api::BackupPolicy {
                        every: "1d".into(),
                        keep: 1,
                    }))
                }
            }
            assert!(matches!(
                h.m.record_with_warm_slot(r, None, None, false, false).await,
                Err(MError::Invalid(_))
            ));
        }
    }

    #[test]
    fn later_lineage_fields_survive_a_rollback() {
        let mut lineage = record();
        lineage.published_by.insert(
            "m_one".into(),
            Published {
                machine: "m_one".into(),
                seq: 42,
            },
        );
        let mut value = serde_json::to_value(lineage).unwrap();
        value["new_in_a_later_release"] = serde_json::json!(true);
        value["published_by"]["m_one"]["another_later_field"] = serde_json::json!(1);
        let _: LineageRecord = serde_json::from_value(value).unwrap();
    }

    #[tokio::test]
    async fn an_expired_lineage_is_an_empty_start_with_a_reason() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        h.ready().await;
        let mut request = h.request("expired");
        request.start = Some(false);
        request.metadata.insert("team".into(), "team_one".into());
        request.volume = Some(api::VolumeSpec {
            size_gb: 1,
            mount: "/cache".into(),
            from: Some(Box::new(api::LineageSource {
                lineage: "cache_main".into(),
                empty: false,
            })),
        });
        let (entry, _) =
            h.m.record_with_warm_slot(request, None, None, false, false)
                .await
                .unwrap();
        h.m.reserve_lineage(&entry).await.unwrap();
        assert_eq!(
            entry.snapshot().volume_from.unwrap().reason.as_deref(),
            Some("expired")
        );
    }

    #[tokio::test]
    async fn the_host_backup_default_is_off_for_a_lineage_volume() {
        let h = crate::machine::tests::harness_config(|cfg| {
            cfg.backup.default_every = "1d".into();
            cfg.backup.default_keep = 2;
        })
        .await;
        h.ready().await;
        let mut request = h.request("lineage");
        request.start = Some(false);
        request.metadata.insert("team".into(), "team_one".into());
        request.volume = Some(api::VolumeSpec {
            size_gb: 1,
            mount: "/cache".into(),
            from: Some(Box::new(api::LineageSource {
                lineage: "cache_main".into(),
                empty: true,
            })),
        });
        let (entry, _) =
            h.m.record_with_warm_slot(request, None, None, false, false)
                .await
                .unwrap();
        assert!(entry.snapshot().backup.policy.is_none());
    }

    #[tokio::test]
    async fn status_reports_lineage_capability_only_while_state_is_readable() {
        use tower::ServiceExt;
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        for (available, expected) in [(true, true), (false, false)] {
            h.m.inner.lineages.lock().unwrap().sweep_safe = available;
            let state = Arc::new(crate::api::AppState {
                mgr: h.m.clone(),
                token: "api".into(),
                metrics_token: String::new(),
                loopback: false,
                openapi: api::OPENAPI,
                tls_fingerprint: String::new(),
            });
            let response = crate::api::router(state)
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/v1/status")
                        .header("authorization", "Bearer api")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let status: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                status["volume_lineage_v1"].as_bool().unwrap_or(false),
                expected
            );
        }
        let e = h.add("m_publisher", state::STOPPED, 256);
        e.rec.lock().unwrap().volume_from = Some(Box::new(api::VolumeFrom {
            lineage: "cache_main".into(),
            generation: None,
            team: "one".into(),
            reason: None,
        }));
        e.rec.lock().unwrap().exit = Some(api::Exit {
            code: 0,
            oom_killed: false,
            vmm_oom_killed: false,
            at: Utc::now(),
            restarting: false,
        });
        assert!(!h
            .m
            .accept_publish(&e.snapshot(), "cache_main")
            .await
            .unwrap());
        assert!(h.m.lineage_get("cache_main").is_none());
    }

    #[tokio::test]
    async fn a_tidy_error_does_not_keep_a_destroyed_machine() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        h.ready().await;
        let e = h.add("m_reader", state::CREATED, 256);
        e.rec.lock().unwrap().volume_from = Some(Box::new(api::VolumeFrom {
            lineage: "cache_main".into(),
            generation: Some("m_head".into()),
            team: "one".into(),
            reason: None,
        }));
        h.disks(&e).await;
        h.pool
            .zfs
            .create("v/cache_main/m_old", 1 << 20)
            .await
            .unwrap();
        h.m.inner.lineages.lock().unwrap().records.insert(
            "cache_main".into(),
            LineageRecord::new("cache_main".into(), "one".into(), 1, None),
        );
        std::fs::write(
            h.pool.dev().join("fail-once-destroy"),
            "byard/v/cache_main/m_old",
        )
        .unwrap();
        h.m.destroy_machine("m_reader", None).await.unwrap();
        assert!(!h.m.inner.machines.lock().unwrap().contains_key("m_reader"));
        assert!(h
            .m
            .inner
            .lineages
            .lock()
            .unwrap()
            .pending_tidy
            .contains("cache_main"));
    }

    #[test]
    fn a_lineage_load_failure_closes_only_lineage_operations() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        store
            .put_durable("lineages", "cache_main", &record())
            .unwrap();
        std::fs::write(store.dir("lineages").join("cache_main.json"), "{").unwrap();
        assert!(!Lineages::load(&store).sweep_safe);
    }

    #[tokio::test]
    async fn a_restarted_lineage_create_fits_the_clone_to_its_record() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        h.ready().await;
        h.pool
            .zfs
            .create("m/publisher/data", 1 << 30)
            .await
            .unwrap();
        h.pool
            .zfs
            .rename_lineage("m/publisher/data", "v/cache_main/m_publisher")
            .await
            .unwrap();
        h.pool
            .zfs
            .snapshot("v/cache_main/m_publisher", "p-m_publisher")
            .await
            .unwrap();
        let entry = h.add("m_restart", state::CREATING, 256);
        entry.rec.lock().unwrap().image = h.request("restart").image;
        entry.rec.lock().unwrap().volume_from = Some(Box::new(api::VolumeFrom {
            lineage: "cache_main".into(),
            generation: Some("m_publisher".into()),
            team: "one".into(),
            reason: None,
        }));
        h.pool
            .zfs
            .create("m/m_restart/root", 1 << 20)
            .await
            .unwrap();
        h.m.recover_create(&entry).await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while entry.snapshot().state == state::CREATING {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("recovery did not finish: {:?}", entry.snapshot()));
        assert_eq!(entry.snapshot().state, state::CREATED);
        assert_eq!(
            h.pool.zfs.volsize("m/m_restart/data").await.unwrap(),
            2u64 << 30
        );
    }
}
