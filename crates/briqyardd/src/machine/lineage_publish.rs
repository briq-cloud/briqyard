//! A lineage publish, including every resumable step after its durable machine intent.

use super::lineages::{next_seq, LineageRecord, Published, LIVE};
use super::*;

impl Manager {
    /// Step 1, before the machine becomes destroying. A retry of an existing intent skips this.
    pub(super) fn check_publish_request(
        &self,
        machine: &Record,
        lineage: &str,
    ) -> Result<(), MError> {
        if machine.suspended
            || machine.state != state::STOPPED
            || consistency::stopped_consistency(machine).consistency != "filesystem"
        {
            return Err(MError::Unclean(
                "publishing requires a filesystem-clean stopped machine".into(),
            ));
        }
        match &machine.volume_from {
            Some(from) if from.lineage == lineage => Ok(()),
            _ => Err(MError::Conflict(
                "publish lineage differs from the machine's volume_from".into(),
            )),
        }
    }

    pub(super) async fn accept_publish(
        &self,
        machine: &Record,
        lineage: &str,
    ) -> Result<bool, MError> {
        self.check_publish_request(machine, lineage)?;
        if self.lineages_available().is_err() {
            return Ok(false);
        }
        let _guard = self.lineage_lock(lineage).await;
        Ok(self
            .lineage_get(lineage)
            .is_none_or(|record| Self::publish_allowed(machine, &record)))
    }

    fn publish_allowed(machine: &Record, lineage: &LineageRecord) -> bool {
        let Some(from) = &machine.volume_from else {
            return false;
        };
        (lineage.state == LIVE
            || (lineage.is_tombstone()
                && lineage
                    .floor
                    .is_some_and(|floor| machine.created_at > floor)))
            && lineage.team == from.team
            && machine
                .volume
                .as_ref()
                .is_some_and(|volume| lineage.state != LIVE || volume.size_gb >= lineage.size_gb)
            && lineage.floor.is_none_or(|floor| machine.created_at > floor)
    }

    fn publish_refusal_cleanup(&self, machine: &Record, lineage: &str) -> Result<()> {
        if self.lineages_available().is_err() {
            return Ok(());
        }
        if self.lineage_get(lineage).is_some() {
            self.with_lineage(lineage, |record| {
                record.publishing.remove(&machine.id);
                record.readers.remove(&machine.id);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Runs under the machine lock and then the lineage lock. Existing intents resume from the
    /// datasets ZFS actually has; clean-stop validation is deliberately not repeated here.
    pub(super) async fn finish_publish(
        &self,
        machine: &Record,
    ) -> Result<Option<api::PublishedVolume>> {
        let Some(lineage_id) = machine.publishing.clone() else {
            return Ok(None);
        };
        let generation = machine.id.clone();
        let source = machine.data_dataset();
        let target = format!("v/{lineage_id}/{generation}");
        let _guard = self.lineage_lock(&lineage_id).await;
        if self.lineages_available().is_err() {
            return Ok(None);
        }

        if let Some(lineage) = self.lineage_get(&lineage_id) {
            if lineage.published_by.contains_key(&generation) {
                let seq = lineage
                    .published_by
                    .get(&generation)
                    .map(|published| published.seq)
                    .unwrap_or(lineage.seq);
                self.publish_refusal_cleanup(machine, &lineage_id)?;
                return Ok(Some(api::PublishedVolume {
                    lineage: lineage_id,
                    generation,
                    seq,
                }));
            }
        }

        let before_rename = self.inner.zfs.exists(&source).await?;
        if before_rename {
            let allowed = match self.lineage_get(&lineage_id) {
                Some(lineage) => Self::publish_allowed(machine, &lineage),
                None => true,
            };
            if !allowed {
                self.publish_refusal_cleanup(machine, &lineage_id)?;
                return Ok(None);
            }
            match self.lineage_get(&lineage_id) {
                Some(existing) if existing.is_tombstone() => {
                    self.with_lineage(&lineage_id, |record| {
                        record.state = LIVE.into();
                        record.size_gb = machine.volume.as_ref().map_or(0, |v| v.size_gb);
                        record.publishing.insert(generation.clone());
                        Ok(())
                    })?
                }
                Some(_lineage) => self.with_lineage(&lineage_id, |record| {
                    record.publishing.insert(generation.clone());
                    Ok(())
                })?,
                None => {
                    let from = machine.volume_from.as_ref().context("lineage source")?;
                    let floor = None;
                    let mut lineage = LineageRecord::new(
                        lineage_id.clone(),
                        from.team.clone(),
                        machine.volume.as_ref().map_or(0, |v| v.size_gb),
                        floor,
                    );
                    lineage.publishing.insert(generation.clone());
                    self.lineage_put(lineage)?;
                }
            }
            self.inner.zfs.rename_lineage(&source, &target).await?;
        } else if !self.inner.zfs.exists(&target).await? {
            // A retry after the ordinary disk teardown has nothing left to publish.
            self.publish_refusal_cleanup(machine, &lineage_id)?;
            return Ok(None);
        }

        let allowed = match self.lineage_get(&lineage_id) {
            Some(lineage) => Self::publish_allowed(machine, &lineage),
            None => false,
        };
        if !allowed {
            self.publish_refusal_cleanup(machine, &lineage_id)?;
            return Ok(None);
        }

        self.inner.zfs.set_volmode_none(&target).await?;
        self.inner
            .zfs
            .snapshot(&target, &format!("p-{generation}"))
            .await?;
        loop {
            let inside = format!("v/{lineage_id}/");
            match self.inner.zfs.origin(&target).await? {
                Some((origin, _)) if origin.starts_with(&inside) => {
                    self.inner.zfs.promote(&target).await?;
                }
                _ => break,
            }
        }
        let seq = next_seq(
            Utc::now().timestamp_micros(),
            self.lineage_get(&lineage_id).map_or(0, |l| l.seq),
        );
        let published = self.with_lineage(&lineage_id, |lineage| {
            lineage.head = Some(generation.clone());
            lineage.size_gb = lineage
                .size_gb
                .max(machine.volume.as_ref().map_or(0, |v| v.size_gb));
            lineage.seq = seq;
            lineage.published_by.insert(
                generation.clone(),
                Published {
                    machine: generation.clone(),
                    seq,
                },
            );
            lineage.publishing.remove(&generation);
            lineage.readers.remove(&generation);
            Ok(api::PublishedVolume {
                lineage: lineage_id.clone(),
                generation: generation.clone(),
                seq,
            })
        })?;
        Ok(Some(published))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::lineages::DELETING;

    #[tokio::test]
    async fn prechecks_require_a_clean_stop_and_the_recorded_lineage() {
        let manager = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let mut record = crate::machine::tests::record();
        record.volume_from = Some(Box::new(api::VolumeFrom {
            lineage: "cache_main".into(),
            generation: None,
            team: String::new(),
            reason: None,
        }));
        assert!(matches!(
            Manager::check_publish_request(&manager.m, &record, "cache_main"),
            Err(MError::Unclean(_))
        ));
        record.state = state::STOPPED.into();
        record.exit = Some(api::Exit {
            code: 0,
            oom_killed: false,
            vmm_oom_killed: false,
            at: Utc::now(),
            restarting: false,
        });
        assert!(Manager::check_publish_request(&manager.m, &record, "other").is_err());
        assert!(Manager::check_publish_request(&manager.m, &record, "cache_main").is_ok());
        record.suspended = true;
        assert!(matches!(
            Manager::check_publish_request(&manager.m, &record, "cache_main"),
            Err(MError::Unclean(_))
        ));
    }

    #[test]
    fn under_lock_rechecks_cover_size_team_state_and_floor() {
        let mut machine = crate::machine::tests::record();
        machine.volume = Some(api::VolumeSpec {
            size_gb: 20,
            mount: "/cache".into(),
            from: None,
        });
        machine.volume_from = Some(Box::new(api::VolumeFrom {
            lineage: "cache_main".into(),
            generation: None,
            team: "one".into(),
            reason: None,
        }));
        let mut lineage = LineageRecord::new("cache_main".into(), "one".into(), 20, None);
        assert!(Manager::publish_allowed(&machine, &lineage));
        lineage.size_gb = 21;
        assert!(!Manager::publish_allowed(&machine, &lineage));
        lineage.size_gb = 20;
        lineage.state = DELETING.into();
        assert!(!Manager::publish_allowed(&machine, &lineage));
        lineage.state = LIVE.into();
        lineage.floor = Some(machine.created_at);
        assert!(
            !Manager::publish_allowed(&machine, &lineage),
            "equal counts as before the floor"
        );
        lineage.floor = Some(machine.created_at - chrono::Duration::microseconds(1));
        assert!(Manager::publish_allowed(&machine, &lineage));
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use crate::machine::lineages::DELETING;

    fn bind(entry: &Entry, lineage: &str, generation: Option<&str>) {
        let mut record = entry.rec.lock().unwrap();
        record.volume = Some(api::VolumeSpec {
            size_gb: 20,
            mount: "/cache".into(),
            from: None,
        });
        record.volume_from = Some(Box::new(api::VolumeFrom {
            lineage: lineage.into(),
            generation: generation.map(str::to_string),
            team: "one".into(),
            reason: None,
        }));
        record.publishing = Some(lineage.into());
        record.state = state::STOPPED.into();
    }

    fn existing(id: &str, head: &str) -> LineageRecord {
        let mut lineage = LineageRecord::new(id.into(), "one".into(), 20, None);
        lineage.head = Some(head.into());
        lineage.published_by.insert(
            head.into(),
            Published {
                machine: head.into(),
                seq: 10,
            },
        );
        lineage.seq = 10;
        lineage
    }

    #[tokio::test]
    async fn every_resumed_step_finishes_and_seq_stays_monotonic() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let z = &h.pool.zfs;
        for (stage, sealed) in [("renamed", false), ("sealed", true)] {
            let id = format!("m_{stage}");
            let e = h.add(&id, state::STOPPED, 256);
            bind(&e, "cache_main", Some("m_old"));
            let mut lineage = existing("cache_main", "m_old");
            lineage.publishing.insert(id.clone());
            lineage.readers.insert(id.clone(), "m_old".into());
            h.m.inner.lineages.lock().unwrap().records.clear();
            h.m.lineage_put(lineage).unwrap();
            z.create(&format!("m/{id}/data"), 1 << 20).await.unwrap();
            z.rename_lineage(&format!("m/{id}/data"), &format!("v/cache_main/{id}"))
                .await
                .unwrap();
            if sealed {
                z.snapshot(&format!("v/cache_main/{id}"), &format!("p-{id}"))
                    .await
                    .unwrap();
            }
            let published = h.m.finish_publish(&e.snapshot()).await.unwrap().unwrap();
            assert!(published.seq > 10, "{stage}");
            let record = h.m.lineage_get("cache_main").unwrap();
            assert_eq!(record.head.as_deref(), Some(id.as_str()));
            assert!(record.publishing.is_empty() && record.readers.is_empty());
            assert_eq!(
                z.volsize(&format!("v/cache_main/{id}")).await.unwrap(),
                1 << 20
            );
        }
        let head = h.add("m_head", state::STOPPED, 256);
        bind(&head, "cache_main", Some("m_old"));
        let mut last = h.m.lineage_get("cache_main").unwrap();
        last.head = Some("m_head".into());
        last.published_by.insert(
            "m_head".into(),
            Published {
                machine: "m_head".into(),
                seq: 99,
            },
        );
        last.seq = 99;
        last.publishing.insert("m_head".into());
        last.readers.insert("m_head".into(), "m_old".into());
        h.m.lineage_put(last).unwrap();
        let done = h.m.finish_publish(&head.snapshot()).await.unwrap().unwrap();
        assert_eq!(done.seq, 99);
        let record = h.m.lineage_get("cache_main").unwrap();
        assert!(record.publishing.is_empty() && record.readers.is_empty());
    }

    #[tokio::test]
    async fn a_pre_rename_refusal_clears_both_records_and_keeps_the_disk() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let e = h.add("m_oldpub", state::STOPPED, 256);
        bind(&e, "cache_main", Some("m_old"));
        h.disks(&e).await;
        let mut lineage = existing("cache_main", "m_old");
        lineage.state = super::super::lineages::DELETING.into();
        lineage.publishing.insert("m_oldpub".into());
        lineage.readers.insert("m_oldpub".into(), "m_old".into());
        h.m.lineage_put(lineage).unwrap();
        assert!(h.m.finish_publish(&e.snapshot()).await.unwrap().is_none());
        assert!(h.pool.zfs.exists("m/m_oldpub/data").await.unwrap());
        let lineage = h.m.lineage_get("cache_main").unwrap();
        assert_eq!(lineage.head.as_deref(), Some("m_old"));
        assert!(!lineage.publishing.contains("m_oldpub"));
        assert!(!lineage.readers.contains_key("m_oldpub"));
    }

    #[tokio::test]
    async fn a_post_rename_refusal_clears_both_records_and_keeps_the_head() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let e = h.add("m_late", state::STOPPED, 256);
        bind(&e, "cache_main", Some("m_old"));
        h.pool.zfs.create("m/m_late/data", 1 << 20).await.unwrap();
        h.pool
            .zfs
            .rename_lineage("m/m_late/data", "v/cache_main/m_late")
            .await
            .unwrap();
        let mut lineage = existing("cache_main", "m_old");
        lineage.state = super::super::lineages::DELETING.into();
        lineage.publishing.insert("m_late".into());
        lineage.readers.insert("m_late".into(), "m_old".into());
        h.m.lineage_put(lineage).unwrap();
        assert!(h.m.finish_publish(&e.snapshot()).await.unwrap().is_none());
        assert!(h.pool.zfs.exists("v/cache_main/m_late").await.unwrap());
        let lineage = h.m.lineage_get("cache_main").unwrap();
        assert_eq!(lineage.head.as_deref(), Some("m_old"));
        assert!(!lineage.publishing.contains("m_late"));
        assert!(!lineage.readers.contains_key("m_late"));
        h.m.tidy_lineage("cache_main").await.unwrap();
        assert!(!h.pool.zfs.exists("v/cache_main/m_late").await.unwrap());
    }

    #[tokio::test]
    async fn destroy_publishes_inside_its_locked_transition() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        h.ready().await;
        let e = h.add("m_publisher", state::STOPPED, 256);
        bind(&e, "cache_main", None);
        e.rec.lock().unwrap().publishing = None;
        e.rec.lock().unwrap().exit = Some(api::Exit {
            code: 0,
            oom_killed: false,
            vmm_oom_killed: false,
            at: Utc::now(),
            restarting: false,
        });
        h.disks(&e).await;
        let result =
            h.m.destroy_machine_with_publish("m_publisher", None, Some("cache_main".into()))
                .await
                .unwrap();
        let published = result.published.unwrap();
        assert_eq!(published.generation, "m_publisher");
        let lineage = h.m.lineage_get("cache_main").unwrap();
        assert_eq!(lineage.head.as_deref(), Some("m_publisher"));
        assert_eq!(lineage.published_by["m_publisher"].seq, published.seq);
        assert!(!h.pool.zfs.exists("m/m_publisher/data").await.unwrap());
    }

    #[tokio::test]
    async fn a_superseded_retry_finishes_without_reclaiming_the_head() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let e = h.add("m_old", state::STOPPED, 256);
        bind(&e, "cache_main", Some("m_older"));
        let mut lineage = existing("cache_main", "m_new");
        lineage.seq = 20;
        lineage.published_by.insert(
            "m_new".into(),
            Published {
                machine: "m_new".into(),
                seq: 20,
            },
        );
        lineage.published_by.insert(
            "m_old".into(),
            Published {
                machine: "m_old".into(),
                seq: 10,
            },
        );
        lineage.publishing.insert("m_old".into());
        h.m.lineage_put(lineage).unwrap();
        h.pool
            .zfs
            .create("v/cache_main/m_old", 1 << 20)
            .await
            .unwrap();
        h.pool
            .zfs
            .snapshot("v/cache_main/m_old", "p-m_old")
            .await
            .unwrap();
        let published = h.m.finish_publish(&e.snapshot()).await.unwrap().unwrap();
        assert_eq!(published.seq, 10);
        assert_eq!(
            h.m.lineage_get("cache_main").unwrap().head.as_deref(),
            Some("m_new")
        );
        assert!(h.m.lineage_get("cache_main").unwrap().publishing.is_empty());
    }

    #[tokio::test]
    async fn a_new_publisher_reopens_a_tombstone_with_its_own_size() {
        let h = crate::machine::tests::harness("10.68.0.0/22", 4096).await;
        let e = h.add("m_reborn", state::STOPPED, 256);
        bind(&e, "cache_main", None);
        h.disks(&e).await;
        let mut lineage = existing("cache_main", "");
        lineage.head = None;
        lineage.published_by.clear();
        lineage.state = DELETING.into();
        lineage.floor = Some(e.snapshot().created_at - chrono::Duration::seconds(1));
        lineage.size_gb = 30;
        h.m.lineage_put(lineage).unwrap();
        assert!(h.m.finish_publish(&e.snapshot()).await.unwrap().is_some());
        let lineage = h.m.lineage_get("cache_main").unwrap();
        assert_eq!((lineage.state.as_str(), lineage.size_gb), (LIVE, 20));
    }
}
