//! Lineage tidy, deletion, tombstones and the guarded dataset sweep.

use super::lineages::{LineageRecord, DELETING, LIVE};
use super::*;
use crate::zfs::SnapshotOf;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Candidate {
    Dataset(String),
    Snapshot { dataset: String, snap: String },
}

/// One destroy at a time, always decided from freshly read state under the lineage lock.
fn tidy_candidate(
    lineage: &LineageRecord,
    volumes: &[String],
    snapshots: &[SnapshotOf],
) -> Option<Candidate> {
    let effective_head = (lineage.state == LIVE)
        .then_some(lineage.head.as_deref())
        .flatten();
    let snapped: std::collections::BTreeSet<&str> =
        snapshots.iter().map(|s| s.dataset.as_str()).collect();
    for volume in volumes {
        let generation = volume.rsplit('/').next().unwrap_or_default();
        if Some(generation) != effective_head
            && !lineage.publishing.contains(generation)
            && !lineage.readers.values().any(|reader| reader == generation)
            && !snapped.contains(volume.as_str())
        {
            return Some(Candidate::Dataset(volume.clone()));
        }
    }
    snapshots.iter().find_map(|snapshot| {
        let generation = snapshot.snap.strip_prefix("p-")?;
        let pinned = lineage.readers.values().any(|reader| reader == generation);
        let is_head = effective_head == Some(generation)
            && snapshot.dataset.ends_with(&format!("/{generation}"));
        let publishing = lineage.publishing.contains(generation);
        (!is_head && !publishing && !pinned && snapshot.clones.is_empty()).then(|| {
            Candidate::Snapshot {
                dataset: snapshot.dataset.clone(),
                snap: snapshot.snap.clone(),
            }
        })
    })
}

impl Manager {
    pub(super) async fn tidy_lineage(&self, id: &str) -> Result<()> {
        let root = format!("v/{id}");
        loop {
            let candidate = {
                let _guard = self.lineage_lock(id).await;
                let Some(lineage) = self.lineage_get(id) else {
                    return Ok(());
                };
                if !self.inner.zfs.exists(&root).await? {
                    break;
                }
                let volumes = self.inner.zfs.volumes_under(&root).await?;
                let snapshots = self.inner.zfs.snapshot_tree(&root).await?;
                tidy_candidate(&lineage, &volumes, &snapshots)
            };
            let Some(candidate) = candidate else {
                break;
            };
            match candidate {
                Candidate::Dataset(dataset) => {
                    self.inner.zfs.destroy(&dataset).await?;
                    let generation = dataset.rsplit('/').next().unwrap_or_default().to_string();
                    let _guard = self.lineage_lock(id).await;
                    if self.lineage_get(id).is_some() {
                        self.with_lineage(id, |lineage| {
                            lineage.published_by.remove(&generation);
                            Ok(())
                        })?;
                    }
                }
                Candidate::Snapshot { dataset, snap } => {
                    self.inner.zfs.destroy_snapshot(&dataset, &snap).await?
                }
            }
        }
        self.settle_lineage_tombstone(id).await
    }

    pub(in crate::machine) fn defer_lineage_tidy(&self, id: &str, error: impl std::fmt::Display) {
        self.inner
            .lineages
            .lock()
            .unwrap()
            .pending_tidy
            .insert(id.into());
        tracing::warn!(lineage = id, %error, "lineage tidy deferred to the tick");
    }

    pub(super) async fn settle_lineage_tombstone(&self, id: &str) -> Result<()> {
        let _guard = self.lineage_lock(id).await;
        let Some(mut lineage) = self.lineage_get(id) else {
            return Ok(());
        };
        let root = format!("v/{id}");
        let empty = !self.inner.zfs.exists(&root).await?
            || (self.inner.zfs.volumes_under(&root).await?.is_empty()
                && self.inner.zfs.snapshot_tree(&root).await?.is_empty());
        if lineage.state == DELETING && empty {
            lineage.head = None;
            lineage.published_by.clear();
        }
        let floor_dead = lineage.floor.is_some_and(|floor| {
            !self.inner.machines.lock().unwrap().values().any(|entry| {
                let machine = entry.rec.lock().unwrap();
                machine.created_at <= floor
                    && machine
                        .volume_from
                        .as_ref()
                        .is_some_and(|from| from.lineage == id)
            })
        });
        if floor_dead {
            lineage.floor = None;
        }
        let forget = lineage.state == DELETING
            && empty
            && lineage.readers.is_empty()
            && lineage.publishing.is_empty()
            && lineage.floor.is_none();
        if forget {
            self.lineage_put(lineage)?;
            let current = self.lineage_get(id).expect("the lineage lock is held");
            let empty = !self.inner.zfs.exists(&root).await?
                || (self.inner.zfs.volumes_under(&root).await?.is_empty()
                    && self.inner.zfs.snapshot_tree(&root).await?.is_empty());
            if current.is_tombstone() && current.floor.is_none() && empty {
                self.inner.zfs.destroy_shallow(&root).await?;
                self.inner.store.delete_durable("lineages", id)?;
                self.inner.lineages.lock().unwrap().records.remove(id);
            }
        } else if lineage != self.lineage_get(id).unwrap_or_default() {
            self.lineage_put(lineage)?;
        }
        Ok(())
    }

    fn lineage_view(&self, lineage: LineageRecord, used: u64) -> api::Lineage {
        let tombstone = lineage.is_tombstone();
        let published = lineage
            .head
            .as_ref()
            .and_then(|generation| lineage.published_by.get(generation));
        let seq = published.map(|published| published.seq);
        let published_by = published.map(|published| published.machine.clone());
        let mut readers: Vec<String> = lineage.readers.clone().into_keys().collect();
        readers.sort();
        api::Lineage {
            id: lineage.id,
            host: String::new(),
            team: lineage.team,
            size_gb: lineage.size_gb,
            seq,
            published_by,
            head: lineage.head,
            used,
            readers,
            state: if tombstone {
                "deleted".into()
            } else {
                lineage.state
            },
        }
    }

    pub async fn list_lineages(&self, team: Option<&str>) -> Result<Vec<api::Lineage>, MError> {
        self.lineages_available()?;
        let records: Vec<LineageRecord> = self
            .inner
            .lineages
            .lock()
            .unwrap()
            .records
            .values()
            .filter(|&record| team.is_none_or(|team| record.team == team))
            .cloned()
            .collect();
        let mut views = Vec::new();
        for lineage in records {
            let used = if self.inner.zfs.exists(&format!("v/{}", lineage.id)).await? {
                self.inner.zfs.used(&format!("v/{}", lineage.id)).await?
            } else {
                0
            };
            views.push(self.lineage_view(lineage, used));
        }
        views.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(views)
    }

    pub async fn get_lineage(&self, id: &str) -> Result<Option<api::Lineage>, MError> {
        self.lineages_available()?;
        let Some(lineage) = self.lineage_get(id) else {
            return Ok(None);
        };
        let root = format!("v/{id}");
        let used = if self.inner.zfs.exists(&root).await? {
            self.inner.zfs.used(&root).await?
        } else {
            0
        };
        Ok(Some(self.lineage_view(lineage, used)))
    }

    pub async fn delete_lineage(&self, id: &str) -> Result<(), MError> {
        if !api::valid_id(id) {
            return Err(invalid("lineage is not a valid id"));
        }
        self.lineages_available()?;
        {
            let _guard = self.lineage_lock(id).await;
            if self.lineage_get(id).is_some() {
                self.with_lineage(id, |lineage| {
                    if lineage.state != DELETING {
                        lineage.state = DELETING.into();
                        lineage.floor = Some(Utc::now());
                    }
                    Ok(())
                })?;
            }
        }
        self.tidy_lineage(id).await?;
        Ok(())
    }

    /// Startup: finish every journal it can, log the rest and let the tick retry. A lineage
    /// anomaly never turns into a host-wide recovery failure.
    pub(super) async fn recover_lineages(&self) {
        let publishers: Vec<(String, String)> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .filter_map(|entry| {
                let machine = entry.snapshot();
                machine.publishing.map(|lineage| (machine.id, lineage))
            })
            .collect();
        for (id, lineage) in publishers {
            if let Err(error) = self.destroy_machine(&id, None).await {
                self.defer_lineage_tidy(&lineage, &error);
                tracing::warn!(machine = id, %error, "lineage publish recovery deferred to the tick");
            }
        }
        let records: Vec<String> = self
            .inner
            .lineages
            .lock()
            .unwrap()
            .records
            .keys()
            .cloned()
            .collect();
        for id in &records {
            let _guard = self.lineage_lock(id).await;
            if self.lineage_get(id).is_some_and(|lineage| {
                lineage
                    .readers
                    .keys()
                    .chain(lineage.publishing.iter())
                    .any(|machine| !self.inner.machines.lock().unwrap().contains_key(machine))
            }) {
                if let Err(error) = self.with_lineage(id, |lineage| {
                    lineage.readers.retain(|machine, _| {
                        self.inner.machines.lock().unwrap().contains_key(machine)
                    });
                    lineage.publishing.retain(|machine| {
                        self.inner.machines.lock().unwrap().contains_key(machine)
                    });
                    Ok(())
                }) {
                    self.defer_lineage_tidy(id, &error);
                }
            }
        }
        for id in records {
            self.inner.lineages.lock().unwrap().pending_tidy.remove(&id);
            if let Err(error) = self.tidy_lineage(&id).await {
                self.defer_lineage_tidy(&id, &error);
            }
        }
        self.sweep_lineage_datasets().await;
    }

    async fn sweep_lineage_datasets(&self) {
        if !self.inner.lineages.lock().unwrap().sweep_safe {
            tracing::warn!("lineage v/ sweep skipped: state was not completely read");
            return;
        }
        let root = "v".to_string();
        if !self.inner.zfs.exists(&root).await.unwrap_or(false) {
            return;
        }
        let (volumes, snapshots) = match (
            self.inner.zfs.volumes_under(&root).await,
            self.inner.zfs.snapshot_tree(&root).await,
        ) {
            (Ok(volumes), Ok(snapshots)) => (volumes, snapshots),
            (Err(error), _) | (_, Err(error)) => {
                tracing::warn!(%error, "lineage v/ sweep read failed");
                return;
            }
        };
        for volume in volumes {
            let parts: Vec<&str> = volume.split('/').collect();
            let [_, id, generation] = parts[..] else {
                continue;
            };
            let known = self.lineage_get(id).is_some_and(|record| {
                record.published_by.contains_key(generation)
                    || record.head.as_deref() == Some(generation)
                    || record.publishing.contains(generation)
            }) || self.inner.machines.lock().unwrap().values().any(|entry| {
                let machine = entry.rec.lock().unwrap();
                machine.publishing.as_deref() == Some(id) && machine.id == generation
            });
            if known {
                continue;
            }
            // Never infer ownership of a snapshot's blocks: another host-side lineage may
            // reference them after a partial re-home. Its own tidy will decide.
            let cloned = snapshots
                .iter()
                .any(|snapshot| snapshot.dataset == volume && !snapshot.clones.is_empty());
            if !cloned {
                if let Err(error) = self.inner.zfs.destroy(&volume).await {
                    tracing::warn!(dataset = volume, %error, "lineage orphan destroy deferred");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lineage() -> LineageRecord {
        let mut lineage = LineageRecord::new("cache_main".into(), "one".into(), 20, None);
        lineage.head = Some("m_head".into());
        lineage
    }

    fn snap(dataset: &str, generation: &str, clones: &[&str]) -> SnapshotOf {
        SnapshotOf {
            dataset: dataset.into(),
            snap: format!("p-{generation}"),
            clones: clones.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn tidy_keeps_head_readers_publishing_and_cloned_snapshots() {
        let mut lineage = lineage();
        lineage.publishing.insert("m_pending".into());
        lineage.readers.insert("m_reader".into(), "m_pinned".into());
        let volumes = [
            "v/cache_main/m_head",
            "v/cache_main/m_old",
            "v/cache_main/m_pending",
        ]
        .map(str::to_string);
        let snapshots = vec![
            snap("v/cache_main/m_head", "m_head", &[]),
            snap("v/cache_main/m_old", "m_old", &["m/x/data"]),
            snap("v/cache_main/m_old", "m_pinned", &[]),
        ];
        assert_eq!(tidy_candidate(&lineage, &volumes, &snapshots), None);
        assert_eq!(
            tidy_candidate(&lineage, &volumes, &[]),
            Some(Candidate::Dataset("v/cache_main/m_old".into()))
        );
        let mut cloned = snapshots.clone();
        cloned[0].clones = vec!["v/cache_main/m_new".into()];
        assert_eq!(tidy_candidate(&lineage, &volumes, &cloned), None);
    }

    #[test]
    fn deleting_has_no_head_and_still_keeps_reader_generations() {
        let mut lineage = lineage();
        lineage.state = DELETING.into();
        lineage.readers.insert("m_reader".into(), "m_pinned".into());
        let volumes = vec!["v/cache_main/m_head".into()];
        let snapshots = vec![
            snap("v/cache_main/m_head", "m_head", &["m/a/data"]),
            snap("v/cache_main/m_head", "m_pinned", &[]),
        ];
        assert_eq!(tidy_candidate(&lineage, &volumes, &snapshots), None);
        let unpinned = vec![snap("v/cache_main/m_head", "m_head", &[])];
        assert_eq!(
            tidy_candidate(&lineage, &volumes, &unpinned),
            Some(Candidate::Snapshot {
                dataset: "v/cache_main/m_head".into(),
                snap: "p-m_head".into()
            })
        );
    }

    #[tokio::test]
    async fn real_tidy_rechecks_candidates_and_leaves_head() {
        let harness = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let zfs = harness.pool.zfs.clone();
        zfs.create("m/a/data", 1 << 30).await.unwrap();
        zfs.rename_lineage("m/a/data", "v/cache_main/m_old")
            .await
            .unwrap();
        zfs.create("m/b/data", 1 << 30).await.unwrap();
        zfs.rename_lineage("m/b/data", "v/cache_main/m_head")
            .await
            .unwrap();
        zfs.snapshot("v/cache_main/m_old", "p-m_old").await.unwrap();
        zfs.snapshot("v/cache_main/m_head", "p-m_head")
            .await
            .unwrap();
        let mut record = lineage();
        record.published_by.insert(
            "m_old".into(),
            super::lineages::Published {
                machine: "m_old".into(),
                seq: 1,
            },
        );
        harness.m.lineage_put(record).unwrap();
        harness.m.tidy_lineage("cache_main").await.unwrap();
        assert!(!zfs.exists("v/cache_main/m_old").await.unwrap());
        assert!(!harness
            .m
            .lineage_get("cache_main")
            .unwrap()
            .published_by
            .contains_key("m_old"));
        assert!(zfs.exists("v/cache_main/m_head").await.unwrap());
        assert_eq!(
            zfs.snapshots("v/cache_main/m_head").await.unwrap(),
            ["p-m_head"]
        );
    }

    #[tokio::test]
    async fn start_sweep_leaves_cloned_orphans_and_needs_complete_records() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let z = &h.pool.zfs;
        z.create("v/unknown/m_plain", 1 << 20).await.unwrap();
        z.create("v/unknown/m_cloned", 1 << 20).await.unwrap();
        z.snapshot("v/unknown/m_cloned", "p-m_cloned")
            .await
            .unwrap();
        z.clone_lineage("v/unknown/m_cloned", "p-m_cloned", "m/reader/data")
            .await
            .unwrap();
        z.device("m/reader/data").await.unwrap();
        z.create("v/unknown/m_uncloned_seal", 1 << 20)
            .await
            .unwrap();
        z.snapshot("v/unknown/m_uncloned_seal", "p-m_uncloned_seal")
            .await
            .unwrap();
        h.m.inner.lineages.lock().unwrap().sweep_safe = true;
        h.m.sweep_lineage_datasets().await;
        assert!(!z.exists("v/unknown/m_plain").await.unwrap());
        assert!(z.exists("v/unknown/m_cloned").await.unwrap());
        assert!(!z.exists("v/unknown/m_uncloned_seal").await.unwrap());
        h.m.inner.lineages.lock().unwrap().sweep_safe = false;
        z.create("v/unknown/m_kept_by_guard", 1 << 20)
            .await
            .unwrap();
        h.m.sweep_lineage_datasets().await;
        assert!(z.exists("v/unknown/m_kept_by_guard").await.unwrap());
    }

    #[tokio::test]
    async fn a_dead_floor_forgets_the_tombstone_and_its_dataset_root() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        std::fs::create_dir_all(h.pool.dev().join("v/cache_main")).unwrap();
        let mut lineage = LineageRecord::new("cache_main".into(), "one".into(), 20, None);
        lineage.state = DELETING.into();
        lineage.floor = Some(Utc::now());
        h.m.lineage_put(lineage).unwrap();
        h.m.settle_lineage_tombstone("cache_main").await.unwrap();
        assert!(h.m.lineage_get("cache_main").is_none());
        assert!(!h.pool.zfs.exists("v/cache_main").await.unwrap());
    }

    #[tokio::test]
    async fn the_api_projects_the_current_head_publication() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let mut record = LineageRecord::new("cache_main".into(), "one".into(), 20, None);
        record.head = Some("m_head".into());
        record.published_by.insert(
            "m_head".into(),
            super::lineages::Published {
                machine: "m_publisher".into(),
                seq: 42,
            },
        );
        let view = h.m.lineage_view(record, 20);
        assert_eq!(
            (view.seq, view.published_by),
            (Some(42), Some("m_publisher".into()))
        );
        assert_eq!(view.state, LIVE);
    }

    #[tokio::test]
    async fn delayed_collectors_cannot_destroy_a_reopened_lineage() {
        use std::time::Duration;
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let id = "cache_main";
        std::fs::create_dir_all(h.pool.dev().join("v/cache_main")).unwrap();
        let mut record = LineageRecord::new(id.into(), "one".into(), 2, None);
        record.state = DELETING.into();
        h.m.lineage_put(record).unwrap();
        let publisher = h.add("m_new", state::STOPPED, 256);
        publisher.rec.lock().unwrap().publishing = Some(id.into());
        publisher.rec.lock().unwrap().volume_from = Some(Box::new(api::VolumeFrom {
            lineage: id.into(),
            generation: None,
            team: "one".into(),
            reason: None,
        }));
        h.disks(&publisher).await;
        std::fs::write(h.pool.dev().join("hold-first-destroy"), []).unwrap();
        let manager = h.m.clone();
        let first = tokio::spawn(async move { manager.settle_lineage_tombstone(id).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !h.pool.dev().join("first-destroy-waiting").exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let manager = h.m.clone();
        let mut second = tokio::spawn(async move { manager.settle_lineage_tombstone(id).await });
        let second_finished = tokio::time::timeout(Duration::from_secs(2), &mut second)
            .await
            .is_ok();
        let manager = h.m.clone();
        let record = publisher.snapshot();
        let mut publish = tokio::spawn(async move { manager.finish_publish(&record).await });
        let publish_finished = tokio::time::timeout(Duration::from_secs(2), &mut publish)
            .await
            .is_ok();
        std::fs::write(h.pool.dev().join("release-first-destroy"), []).unwrap();
        first.await.unwrap().unwrap();
        if !second_finished {
            second.await.unwrap().unwrap();
        }
        if !publish_finished {
            publish.await.unwrap().unwrap();
        }
        assert!(h.pool.zfs.exists("v/cache_main/m_new").await.unwrap());
        assert_eq!(h.m.lineage_get(id).unwrap().head.as_deref(), Some("m_new"));
    }
}
