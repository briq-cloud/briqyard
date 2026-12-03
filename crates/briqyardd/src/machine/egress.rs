//! Per-start conntrack tags (ADR 0161): monotonic, durable and never recycled.

use super::*;

mod detector;
mod drain;
pub(super) use detector::{metrics, run, Observation};

pub(super) const MAX_TAG: u32 = 0x7fff_ffff;
const HIGH_WATER: &str = "egress_tag_high_water";

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Attachment {
    #[default]
    None,
    Restorable(u32),
    Owned(u32),
}

impl Attachment {
    pub(super) fn owned(self) -> Option<u32> {
        match self {
            Self::Owned(tag) => Some(tag),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Tags {
    pub(super) high_water: u32,
}

impl Tags {
    pub(super) fn load(store: &Store) -> Result<Self> {
        let high_water = store
            .get_meta(HIGH_WATER)?
            .map(|value| value.parse().context("egress tag high-water mark"))
            .transpose()?
            .unwrap_or(0);
        Ok(Self { high_water })
    }

    fn draw(&mut self, store: &Store) -> Result<Option<u32>> {
        let Some(next) = self.high_water.checked_add(1).filter(|tag| valid_tag(*tag)) else {
            return Ok(None);
        };
        store.put_meta(HIGH_WATER, &next.to_string())?;
        store.sync_dir("meta")?;
        self.high_water = next;
        Ok(Some(next))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) id: String,
    pub(super) namespace: String,
    pub(super) ip: String,
    pub(super) tag: u32,
}

/// A tag is attributable only while exactly one candidate owns it and its address.
pub(super) fn unique_bindings<'a>(records: impl Iterator<Item = &'a Record>) -> Vec<Binding> {
    let mut addresses = HashMap::new();
    let mut tags = HashMap::new();
    let valid: Vec<Binding> = records
        .filter_map(|record| {
            let tag = record.egress_tag.filter(|tag| valid_tag(*tag))?;
            record.ip.parse::<Ipv4Addr>().ok()?;
            *addresses.entry(record.ip.clone()).or_insert(0usize) += 1;
            *tags.entry(tag).or_insert(0usize) += 1;
            Some(Binding {
                id: record.id.clone(),
                namespace: record.namespace.clone(),
                ip: record.ip.clone(),
                tag,
            })
        })
        .collect();
    let mut valid: Vec<Binding> = valid
        .into_iter()
        .filter(|binding| addresses[&binding.ip] == 1 && tags[&binding.tag] == 1)
        .collect();
    valid.sort_by(|a, b| (&a.ip, a.tag).cmp(&(&b.ip, b.tag)));
    valid
}

impl Manager {
    /// Raises the floor from every surviving record, then gives adopted running machines
    /// started by an older daemon a tag before the initial ruleset is rendered.
    pub(super) fn restore_egress_tags(&self) -> Result<()> {
        let entries: Vec<Arc<Entry>> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        let highest = entries
            .iter()
            .filter_map(|entry| entry.snapshot().egress_tag)
            .filter(|tag| valid_tag(*tag))
            .max()
            .unwrap_or(0);
        {
            let mut tags = self.inner.egress_tags.lock().unwrap();
            if highest > tags.high_water {
                self.inner
                    .store
                    .put_meta(HIGH_WATER, &highest.to_string())?;
                self.inner.store.sync_dir("meta")?;
                tags.high_water = highest;
            }
        }
        for entry in &entries {
            let record = entry.snapshot();
            if record.state == state::RUNNING && !record.egress_tag.is_some_and(valid_tag) {
                self.allocate_egress_tag(entry)?;
            }
        }
        let records: Vec<_> = entries.iter().map(|entry| entry.snapshot()).collect();
        for binding in network::startup_egress_bindings(&records) {
            let entry = self.entry(&binding.id)?;
            let mut attachment = entry.egress_attachment.lock().unwrap();
            if *attachment == Attachment::None {
                *attachment = Attachment::Restorable(binding.tag);
            }
        }
        Ok(())
    }

    /// Persist the floor first: a crash may burn a tag, never issue it twice. Exhaustion is
    /// deliberately not a start failure; this run simply has no flow measurements.
    fn allocate_egress_tag(&self, entry: &Entry) -> Result<Option<u32>> {
        let tag = if entry.snapshot().ip.parse::<Ipv4Addr>().is_ok() {
            self.inner
                .egress_tags
                .lock()
                .unwrap()
                .draw(&self.inner.store)?
        } else {
            None
        };
        self.save_edit(entry, |record| {
            let changed = record.egress_tag != tag;
            record.egress_tag = tag;
            changed
        })?;
        Ok(tag)
    }

    pub(super) fn prepare_egress_attachment(&self, id: &str) -> Result<Option<u32>> {
        let entry = self.entry(id)?;
        let owner = entry.egress_attachment.lock().unwrap().owned();
        let tag = match owner {
            Some(_) => owner,
            None => self.allocate_egress_tag(&entry)?,
        };
        entry.claim_egress_attachment(tag)?;
        Ok(tag)
    }
}

impl Entry {
    pub(super) fn reclaim_egress_attachment(&self) -> Result<Option<u32>> {
        let record = self.snapshot();
        let attachment = *self.egress_attachment.lock().unwrap();
        match attachment {
            Attachment::Restorable(tag) | Attachment::Owned(tag)
                if record.state == state::RUNNING && record.egress_tag == Some(tag) =>
            {
                self.claim_egress_attachment(Some(tag))?;
                Ok(Some(tag))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn claim_egress_attachment(&self, tag: Option<u32>) -> Result<()> {
        let record = self.rec.lock().unwrap();
        anyhow::ensure!(
            record.state != state::DESTROYING
                && record.egress_tag.filter(|tag| valid_tag(*tag)) == tag,
            "egress attachment no longer matches machine {}",
            record.id
        );
        let mut owner = self.egress_attachment.lock().unwrap();
        anyhow::ensure!(
            owner.owned().is_none() || owner.owned() == tag,
            "previous egress attachment of machine {} is not revoked",
            record.id
        );
        *owner = tag.map_or(Attachment::None, Attachment::Owned);
        if let Some(tag) = tag {
            self.events.activate_egress(&record.id, tag);
        }
        Ok(())
    }
}

pub(super) fn valid_tag(tag: u32) -> bool {
    (1..=MAX_TAG).contains(&tag)
}

impl Manager {
    pub async fn run_egress_detector(self) {
        run(self).await;
    }

    pub(super) fn egress_metrics(
        &self,
    ) -> (
        metrics::EgressHealth,
        BTreeMap<String, metrics::EgressMachine>,
    ) {
        metrics(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_nonzero_31_bit_values() {
        assert!(!valid_tag(0));
        assert!(valid_tag(1));
        assert!(valid_tag(MAX_TAG));
        assert!(!valid_tag(MAX_TAG + 1));
        assert_eq!(MAX_TAG.checked_add(1).filter(|tag| valid_tag(*tag)), None);
    }

    #[test]
    fn the_floor_survives_a_reload_and_exhaustion_does_not_wrap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        let mut tags = Tags::load(&store).unwrap();
        assert_eq!(tags.draw(&store).unwrap(), Some(1));
        assert_eq!(tags.draw(&store).unwrap(), Some(2));
        let mut restored = Tags::load(&store).unwrap();
        assert_eq!(restored.draw(&store).unwrap(), Some(3));
        restored.high_water = MAX_TAG;
        assert_eq!(restored.draw(&store).unwrap(), None);
        assert_eq!(Tags::load(&store).unwrap().high_water, 3);
    }
}
