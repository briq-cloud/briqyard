//! A namespace's quota (ADR 0025) and the host's committed memory.

use super::*;

/// Whether `need` MB more fit next to `used` on a host of `cap`.
pub(super) fn admit(used: u32, cap: u32, need: u32) -> Result<(), MError> {
    admit_memory(used, cap, need, false)
}

pub(super) fn admit_memory(used: u32, cap: u32, need: u32, can_retry: bool) -> Result<(), MError> {
    match used.checked_add(need) {
        Some(total) if total <= cap => Ok(()),
        _ if can_retry && need <= cap => Err(MError::HostMemoryRefused(format!(
            "{used} MB used of {cap}"
        ))),
        _ => Err(MError::Capacity(format!("{used} MB used of {cap}"))),
    }
}

/// The CPU-time budget is reserved under the same lock as memory.
pub(super) fn admit_cpu(used: u32, cap: u32, need: u32) -> Result<(), MError> {
    match used.checked_add(need) {
        Some(total) if total <= cap => Ok(()),
        _ => Err(MError::Capacity(format!(
            "{used} CPU millis used of {cap}, {need} more asked"
        ))),
    }
}

/// A limit of a namespace's quota that a create or a start would pass (ADR 0025).
#[derive(Debug, PartialEq)]
pub(super) struct Exceeded {
    pub(super) namespace: String,
    pub(super) resource: &'static str,
    pub(super) limit: u32,
    pub(super) used: u32,
    pub(super) need: u32,
}

impl std::fmt::Display for Exceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "namespace {}'s quota: {} {} of {} used, {} more asked",
            self.namespace, self.resource, self.used, self.limit, self.need
        )
    }
}

impl Exceeded {
    pub(super) fn event(&self, message: String) -> Ev {
        Ev::warning(reason::QUOTA_EXCEEDED, message).data(json!({
            "resource": self.resource, "limit": self.limit, "used": self.used, "need": self.need,
        }))
    }
}

/// The first limit of `quota` that `need` more would pass next to `used`; a resource the
/// request does not ask for is never refused, even past a limit lowered under the use.
pub(super) fn over_quota(
    namespace: &str,
    quota: &api::Quota,
    used: &api::QuotaUse,
    need: &api::QuotaUse,
) -> Option<Exceeded> {
    [
        ("machines", quota.machines, used.machines, need.machines),
        ("disk_gb", quota.disk_gb, used.disk_gb, need.disk_gb),
        ("memory_mb", quota.memory_mb, used.memory_mb, need.memory_mb),
        (
            "cpu_millis",
            quota.cpu_millis(),
            used.cpu_millis(),
            need.cpu_millis(),
        ),
    ]
    .into_iter()
    .find_map(|(resource, limit, used, need)| {
        let limit = limit?;
        (need > 0 && used.checked_add(need).is_none_or(|total| total > limit)).then(|| Exceeded {
            namespace: namespace.into(),
            resource,
            limit,
            used,
            need,
        })
    })
}

/// What a machine of this record counts toward its namespace's quota: itself, its volume, and
/// its size while it holds memory, or when `starting` it is about to.
pub(super) fn quota_need(r: &Record, starting: bool) -> api::QuotaUse {
    let runs = starting || commits_memory(r);
    api::QuotaUse {
        machines: 1,
        memory_mb: if runs { r.size.memory_mb } else { 0 },
        vcpus: if runs { r.size.vcpus } else { 0 },
        cpu_millis: Some(if runs { r.size.cpu_millis() } else { 0 }),
        disk_gb: r.volume.as_ref().map_or(0, |v| v.size_gb).saturating_add(
            if r.warm_slot.is_some() {
                r.clone_origin
                    .as_ref()
                    .map_or(0, |o| o.artifact.recipe.root_disk_gb)
            } else {
                0
            },
        ),
    }
}

/// What a namespace's machines hold, its gateway included: its quota's use.
pub(super) fn namespace_use(
    machines: &HashMap<String, Arc<Entry>>,
    namespace: &str,
) -> api::QuotaUse {
    let mut u = api::QuotaUse {
        cpu_millis: Some(0),
        ..Default::default()
    };
    for e in machines.values() {
        let r = e.rec.lock().unwrap();
        if r.namespace == namespace {
            let n = quota_need(&r, false);
            u.machines = u.machines.saturating_add(n.machines);
            u.memory_mb = u.memory_mb.saturating_add(n.memory_mb);
            u.cpu_millis = Some(u.cpu_millis().saturating_add(n.cpu_millis()));
            u.vcpus = u.vcpus.saturating_add(n.vcpus);
            u.disk_gb = u.disk_gb.saturating_add(n.disk_gb);
        }
    }
    u
}

/// Where a namespace's quota versions start: random and odd (never 0, which a record from
/// before versions reads as and the wire omits), so a version read before the namespace was
/// deleted never matches the one made again.
pub(super) fn fresh_quota_version() -> u64 {
    (rand::random::<u64>() >> 12) | 1
}

impl Manager {
    // --- quotas (ADR 0025) ---

    /// The first limit of the namespace's quota that a machine of this size would pass, when
    /// it is counted already for what it owns (a start's own memory, a paused slot's). The
    /// quota is read here, under the machines' lock the caller holds, and a quota write is
    /// answered only after it has taken that lock (it reads the use): a hold it acknowledged
    /// is seen by every start that has not yet taken its memory, and waited for by the ones
    /// that have.
    pub(super) fn quota_refusal(
        &self,
        machines: &HashMap<String, Arc<Entry>>,
        namespace: &str,
        own: &api::Size,
        size: &api::Size,
    ) -> Option<Exceeded> {
        let need = api::QuotaUse {
            memory_mb: size.memory_mb,
            vcpus: size.vcpus,
            cpu_millis: Some(size.cpu_millis()),
            ..Default::default()
        };
        self.quota_over(machines, namespace, own, &need, api::Quota::default())
    }

    /// `quota_refusal` for any need. `unmade` is the quota of a namespace the map does not hold yet (a
    /// move into one that is being made): the one read when the caller looked it up.
    pub(super) fn quota_over(
        &self,
        machines: &HashMap<String, Arc<Entry>>,
        namespace: &str,
        own: &api::Size,
        need: &api::QuotaUse,
        unmade: api::Quota,
    ) -> Option<Exceeded> {
        let quota = self.namespace_of(namespace).map_or(unmade, |t| t.rec.quota);
        let mut held = self.namespace_use(machines, namespace);
        held.memory_mb = held.memory_mb.saturating_sub(own.memory_mb);
        held.cpu_millis = Some(held.cpu_millis().saturating_sub(own.cpu_millis()));
        held.vcpus = held.vcpus.saturating_sub(own.vcpus);
        over_quota(namespace, &quota, &held, need)
    }

    /// A revision published before its directory sync succeeded is not certified: until a
    /// sync does, every answer about the namespace's quota is a retryable refusal, so a version
    /// a reader sees is one a crash cannot take back.
    fn settle_quota(&self, namespace: &str) -> Result<(), MError> {
        self.check_move_namespace(namespace)?;
        if self
            .inner
            .rename_unresolved
            .lock()
            .unwrap()
            .contains(namespace)
        {
            return Err(MError::QuotaUnsynced(format!(
                "namespace {namespace}: a rename could not be written, and only a restart settles which name holds the quota"
            )));
        }
        if !self
            .inner
            .quota_unsynced
            .lock()
            .unwrap()
            .contains(namespace)
        {
            return Ok(());
        }
        self.inner
            .store
            .sync_dir(crate::store::NAMESPACES)
            .map_err(|e| MError::QuotaUnsynced(format!("{e:#}")))?;
        self.inner.quota_unsynced.lock().unwrap().remove(namespace);
        Ok(())
    }

    /// The namespace's quota and what it holds, read between two writes: a writer holds
    /// `quota_writes` from its record's rename to the answer of its directory sync, so a
    /// reader never sees a revision the writer then answers `QuotaUnsynced` for.
    pub async fn quota(&self, namespace: &str) -> Result<api::NamespaceQuota, MError> {
        let _write = self.inner.quota_writes.lock().await;
        self.quota_held(namespace)
    }

    /// `quota` for a caller that holds `quota_writes`.
    fn quota_held(&self, namespace: &str) -> Result<api::NamespaceQuota, MError> {
        self.settle_quota(namespace)?;
        let rec = self.namespace_of(namespace).ok_or(MError::NotFound)?.rec;
        let used = self.namespace_use(&self.inner.machines.lock().unwrap(), namespace);
        Ok(api::NamespaceQuota {
            namespace: namespace.into(),
            quota: rec.quota,
            used,
            version: rec.quota_version,
        })
    }

    /// Puts the namespace's quota, the namespace made when it has nothing yet (as a gateway is), so
    /// its first create is held to it. A quota under the use stops nothing: what comes next
    /// is refused.
    ///
    /// With `if_match`, the write lands only on that version of the quota: a namespace that
    /// does not exist is `NotFound` and is not made, a version that moved is `QuotaMoved` with the
    /// quota as it is. The comparison, the record's write and the version returned are one step
    /// under `quota_writes`, taken inside the admission guard a delete holds for writing, so a
    /// write that waited for its turn (a client that gave up included) is judged when it runs.
    pub async fn set_quota(
        &self,
        namespace: &str,
        quota: api::Quota,
        if_match: Option<u64>,
    ) -> Result<api::NamespaceQuota, MError> {
        check_namespace_id(namespace)?;
        if if_match == Some(0) {
            return Err(MError::Invalid(
                "If-Match 0: no quota is at version 0, read it for its version".into(),
            ));
        }
        let _admission = self.inner.namespace_lifecycle.read().await;
        let _write = self.inner.quota_writes.lock().await;
        self.settle_quota(namespace)?;
        let mut t = match if_match {
            Some(_) => self.namespace_of(namespace).ok_or(MError::NotFound)?,
            None => self.ensure_namespace(namespace).await?,
        };
        if if_match.is_some_and(|at| at != t.rec.quota_version) {
            return Err(MError::QuotaMoved(Box::new(self.quota_held(namespace)?)));
        }
        t.rec.quota = quota;
        t.rec.quota_version = t.rec.quota_version.checked_add(1).unwrap_or(1);
        self.inner
            .store
            .put_durable_published(crate::store::NAMESPACES, namespace, &t.rec, || {
                if let Some(kept) = self.inner.namespaces.lock().unwrap().get_mut(namespace) {
                    kept.rec.quota = t.rec.quota;
                    kept.rec.quota_version = t.rec.quota_version;
                }
                self.inner
                    .quota_unsynced
                    .lock()
                    .unwrap()
                    .insert(namespace.to_owned());
            })
            .map_err(|e| MError::QuotaUnsynced(format!("{e:#}")))?;
        self.inner.quota_unsynced.lock().unwrap().remove(namespace);
        self.quota_held(namespace)
    }
}

/// What the machines in the map hold now: memory and vCPUs committed (a create that will start
/// them included, ADR 0048), and how many are up.
pub(super) fn committed(machines: &HashMap<String, Arc<Entry>>) -> (api::Capacity, usize) {
    let mut used = api::Capacity {
        cpu_millis: Some(0),
        ..Default::default()
    };
    let mut up = 0;
    for e in machines.values() {
        let r = e.rec.lock().unwrap();
        if e.commits_memory(&r) {
            up += usize::from(holds_memory(&r.state));
            used.memory_mb = used.memory_mb.saturating_add(e.memory_charge(&r));
            used.cpu_millis = Some(used.cpu_millis().saturating_add(r.size.cpu_millis()));
            used.vcpus = used.vcpus.saturating_add(r.size.vcpus);
        }
    }
    (used, up)
}

impl Manager {
    pub(super) fn committed_with_moves(
        &self,
        machines: &HashMap<String, Arc<Entry>>,
        consuming: Option<&str>,
    ) -> (api::Capacity, usize) {
        let (mut used, up) = committed(machines);
        for (machine, size) in &*self.inner.stopped_move_compute.lock().unwrap() {
            if consuming == Some(machine.as_str()) {
                continue;
            }
            used.memory_mb = used
                .memory_mb
                .saturating_add(host_memory(size.memory_mb).unwrap_or(u32::MAX));
            used.cpu_millis = Some(used.cpu_millis().saturating_add(size.cpu_millis()));
            used.vcpus = used.vcpus.saturating_add(size.vcpus);
        }
        (used, up)
    }
}
