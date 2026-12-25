//! A namespace's bridge and rules, and the egress policy of each machine.

use super::*;
use crate::netw::dns::Source;

impl Manager {
    // --- namespaces ---

    pub(super) async fn plumb_namespace(&self, t: &Namespace) -> Result<()> {
        self.inner.net.ensure_bridge(&t.subnet).await?;
        self.inner.dns.listen(t.subnet.gateway()).await?;
        Ok(())
    }

    pub(super) fn free_namespace_subnet(
        &self,
        namespaces: &HashMap<String, Namespace>,
    ) -> Result<u32> {
        self.require_known_source_subnet_holds(namespaces)?;
        let mut used: Vec<u32> = namespaces.values().map(|t| t.rec.subnet_index).collect();
        self.stopped_move_subnets(&mut used);
        used.extend(
            self.inner
                .launch_holds
                .lock()
                .unwrap()
                .values()
                .map(|i| i.subnet_index),
        );
        used.extend(self.inner.namespace_reserved.lock().unwrap().values());
        used.extend(
            self.assignment_targets()
                .iter()
                .map(|target| target.subnet_index),
        );
        netw::first_free(used, 0, self.inner.range.count() - 1)
            .ok_or_else(|| anyhow!("no namespace subnet left"))
    }

    /// A name whose rename could not be written is not made again: a fresh record would
    /// replace the on-disk one that may hold a quota already acknowledged.
    pub(super) fn refuse_unresolved_rename(&self, id: &str) -> Result<(), UnresolvedRename> {
        if self.inner.rename_unresolved.lock().unwrap().contains(id) {
            return Err(UnresolvedRename(format!(
                "namespace {id}: a rename could not be written; restart the daemon before this name is used again"
            )));
        }
        Ok(())
    }

    /// The namespace `id`, made if it does not exist. Namespaces are made in parallel, one
    /// namespace once: `namespace_create` is held only to choose and reserve the subnet index,
    /// so two namespaces made together never read the same free index; the bridge and the
    /// durable record are done outside it, under the namespace's own turn, so a second create of
    /// the same namespace waits and then finds it made. Once the mutation is fenced, a failed
    /// effect retains its subnet reservation for reconciliation. The namespace exists for others
    /// only once its durable record is written and it is in `namespaces`.
    /// Callers hold `namespace_lifecycle` shared, so a delete never runs over a namespace being made.
    pub(super) async fn ensure_namespace(&self, id: &str) -> Result<Namespace> {
        let _turn = self.inner.namespace_turns.take(id, "").await;
        self.check_move_namespace(id)?;
        let (t, reserved) = {
            let _picking = self.inner.namespace_create.lock().await;
            self.refuse_unresolved_rename(id)?;
            if let Some(t) = self.inner.namespaces.lock().unwrap().get(id) {
                return Ok(t.clone());
            }
            anyhow::ensure!(
                !self
                    .inner
                    .namespace_reserved
                    .lock()
                    .unwrap()
                    .contains_key(id),
                "namespace {id} has an unresolved creation"
            );
            let namespaces = self.inner.namespaces.lock().unwrap();
            let idx = self.free_namespace_subnet(&namespaces)?;
            let t = Namespace::new(
                NamespaceRec {
                    id: id.to_string(),
                    subnet_index: idx,
                    created_at: Utc::now(),
                    quota: api::Quota::default(),
                    quota_version: quotas::fresh_quota_version(),
                },
                self.inner.range.subnet(idx)?,
            );
            let reserved = Reservation::take(&self.inner.namespace_reserved, id, idx);
            (t, reserved)
        };
        let ticket = self
            .begin_execution_mutation(&[id.to_owned()], execution_fence::MutationMode::Broaden)?;
        // A cancelled future is an uncertain effect too. Once the ticket exists, dropping
        // this guard must not return its subnet to the allocator.
        let mut reserved = reserved;
        reserved.retain_on_drop();
        // Persist the subnet reservation before a network effect can outlive this process.
        self.inner
            .store
            .put_durable(crate::store::NAMESPACES, id, &t.rec)?;
        self.plumb_namespace(&t).await?;
        self.inner
            .namespaces
            .lock()
            .unwrap()
            .insert(id.to_string(), t.clone());
        // Only now: the index is never free between the reservation and the namespace.
        reserved.release_on_drop();
        drop(reserved);
        self.finish_execution_mutation(&ticket)?;
        Ok(t)
    }

    /// Installs the host's nftables tables, once at start, then lets the machines they leave
    /// open out of the resolver: a machine kept inside is registered while the tables render,
    /// before they apply, and an open one only after they did (ADR 0015).
    pub(super) async fn apply_rules(&self) -> Result<()> {
        let (rules, open) = self.render_rules()?;
        rules.apply().await?;
        for (gateway, ip) in open {
            self.dns_settle(gateway, &ip, Source::Open);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn rules(&self) -> Result<Ruleset> {
        Ok(self.render_rules()?.0)
    }

    /// The tables as the daemon starts. A running record may be adopted with its TAP, so it
    /// is pinned here with its egress policy, which `policies` and the resolver then hold;
    /// everything else pins and sets its policy as it goes. A `via` machine whose gateway
    /// machine is gone (destroyed while it ran, then the daemon crashed) gets no pin: nothing
    /// it sends leaves its TAP. Every machine's internet traffic is counted, from zero.
    pub(super) fn render_rules(&self) -> Result<(Ruleset, Vec<(Ipv4Addr, String)>)> {
        let cfg = &self.inner.cfg;
        let all: Vec<Record> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .filter_map(|entry| {
                let record = entry.snapshot();
                self.assignment_publication_allowed(&record, entry.identity_trusted.load(Relaxed))
                    .then_some(record)
            })
            .collect();
        let mut counted: Vec<String> = all.iter().map(|r| r.ip.clone()).collect();
        counted.sort();
        // A bound gateway is unverified until its current process is read back: the daemon
        // starts with every one of them closed to the namespace's machines (ADR 0143).
        let mut gated: Vec<String> = self
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .filter_map(|entry| {
                let r = entry.rec.lock().unwrap();
                (r.is_gateway() && r.gateway_policy.is_some()).then(|| r.ip.clone())
            })
            .collect();
        gated.sort();
        let running = all.iter().filter(|r| r.live_network());
        let mut egress_tags = Vec::new();
        for record in running.clone() {
            if let Some(tag) = self.entry(&record.id)?.reclaim_egress_attachment()? {
                egress_tags.push((record.ip.clone(), tag));
            }
        }
        egress_tags.sort();
        let unsupported = self.unsupported_policy_records();
        let mut pins = Vec::new();
        let mut members = Vec::new();
        let mut open = Vec::new();
        for r in running {
            if unsupported.contains(&r.id) {
                continue;
            }
            if r.template_birth.as_ref().is_some_and(|b| !b.is_service())
                || r.clone_origin
                    .as_ref()
                    .is_some_and(|o| o.stage != templates::CloneStage::Active)
            {
                continue;
            }
            // Dependencies must come from the same publication-approved snapshot: a
            // legacy via policy cannot expose an assigned target before its adoption.
            let Ok(policy) = self.policy_for_records(r, &all) else {
                continue;
            };
            pins.push((netw::tap_name(&r.id), r.ip.clone()));
            members.push((netw::bridge_name(r.subnet_index), r.ip.clone()));
            let gateway = match &policy {
                Some((gateway, _)) => Some(*gateway),
                None => self.namespace_of(&r.namespace).map(|t| t.subnet.gateway()),
            };
            if let Some(gateway) = gateway {
                match Self::source_for(policy.as_ref().map(|(_, p)| p)) {
                    Source::Inside => self.dns_settle(gateway, &r.ip, Source::Inside),
                    Source::Open => open.push((gateway, r.ip.clone())),
                }
            }
            if let Some((gateway, p)) = policy {
                self.hold_policy(&r.id, gateway, p);
            }
        }
        pins.sort();
        members.sort();
        let mut policies: Vec<nft::Policy> = self
            .inner
            .policies
            .lock()
            .unwrap()
            .values()
            .map(|(_, p)| p.clone())
            .collect();
        policies.sort_by(|a, b| a.ip().cmp(b.ip()));
        let rules = Ruleset {
            egress: self.inner.egress.clone(),
            range: self.inner.range.to_string(),
            allowed_clients: cfg
                .ingress
                .allowed_clients
                .iter()
                .map(|c| netw::cidr(c))
                .collect::<Result<_>>()?,
            ports: netw::nft::daemon_ports(&cfg.listen, &cfg.ingress.http, &cfg.ingress.tcp_ports)?,
            host_ports: cfg.network.host_ports.clone(),
            pins,
            members,
            policies,
            counted,
            egress_tags,
            gated,
        };
        Ok((rules, open))
    }

    // --- egress (ADR 0015) ---

    /// An egress policy a machine of `namespace` may take: one of the modes, and for `via` a
    /// machine of the same namespace other than `me`, or the namespace's gateway.
    pub(super) fn check_egress(
        &self,
        e: &api::Egress,
        namespace: &str,
        me: &str,
    ) -> Result<(), MError> {
        e.check().map_err(invalid)?;
        if e.mode == api::egress::VIA {
            let target = self.via_target(e, namespace, me)?;
            if e.gateway_policy.is_some() && e.gateway_policy != target.gateway_policy {
                return Err(invalid(
                    "egress.gateway_policy: the namespace's gateway does not carry this policy",
                ));
            }
        }
        Ok(())
    }

    /// The address of the machine a `via` policy names: fixed for that machine's life.
    fn via_target(&self, e: &api::Egress, namespace: &str, me: &str) -> Result<Record, MError> {
        let id = if e.via_gateway() {
            self.gateway_of(namespace)
                .ok_or_else(|| no_gateway(namespace))?
                .snapshot()
                .id
        } else {
            e.via.clone().unwrap_or_default()
        };
        // Keep self-refusal before the live-map lookup, as in ordinary admission.
        if id == me {
            return Err(invalid("egress.via names the machine itself"));
        }
        let entry = self.inner.machines.lock().unwrap().get(&id).cloned();
        let target = entry.and_then(|entry| {
            let record = entry.snapshot();
            self.assignment_publication_allowed(&record, entry.identity_trusted.load(Relaxed))
                .then_some(record)
        });
        checked_via_target(&id, target, namespace, me)
    }

    /// Resolve against one supplied snapshot during startup, before machines are loaded.
    fn via_target_records(
        e: &api::Egress,
        namespace: &str,
        me: &str,
        records: &[Record],
    ) -> Result<Record, MError> {
        let id = if e.via_gateway() {
            records
                .iter()
                .find(|record| {
                    record.namespace == namespace
                        && record.is_gateway()
                        && record.state != state::DESTROYING
                })
                .map(|record| record.id.clone())
                .ok_or_else(|| no_gateway(namespace))?
        } else {
            e.via.clone().unwrap_or_default()
        };
        let target = records.iter().find(|record| record.id == id).cloned();
        checked_via_target(&id, target, namespace, me)
    }

    /// The policy a record asks for, resolved against its namespace, with the namespace's gateway:
    /// `None` for open with nothing to limit. An open machine's limits are its own over the
    /// host's (ADR 0018); `via` and `none` never reach the NAT, so they carry none.
    pub(super) fn policy_for(&self, r: &Record) -> Result<Option<(Ipv4Addr, nft::Policy)>, MError> {
        self.policy_for_resolved(r, |egress, namespace, me| {
            self.via_target(egress, namespace, me)
        })
    }

    pub(super) fn policy_for_records(
        &self,
        r: &Record,
        records: &[Record],
    ) -> Result<Option<(Ipv4Addr, nft::Policy)>, MError> {
        self.policy_for_resolved(r, |egress, namespace, me| {
            Self::via_target_records(egress, namespace, me, records)
        })
    }

    fn policy_for_resolved(
        &self,
        r: &Record,
        resolve: impl FnOnce(&api::Egress, &str, &str) -> Result<Record, MError>,
    ) -> Result<Option<(Ipv4Addr, nft::Policy)>, MError> {
        r.egress.check().map_err(invalid)?;
        let limits = self.inner.cfg.egress_limits.with(&r.limits);
        if r.egress.mode == api::egress::OPEN && limits.is_none() {
            return Ok(None);
        }
        let t = self
            .namespace_of(&r.namespace)
            .ok_or_else(|| anyhow!("namespace network is gone"))?;
        let gateway = t.subnet.gateway();
        let ip = r.ip.clone();
        let p = match r.egress.mode.as_str() {
            api::egress::OPEN => nft::Policy::Open { ip, limits },
            api::egress::VIA => {
                let target = resolve(&r.egress, &r.namespace, &r.id)?;
                if r.egress.gateway_policy.is_some()
                    && r.egress.gateway_policy != target.gateway_policy
                {
                    return Err(invalid(
                        "egress.gateway_policy: the namespace's gateway does not carry this policy",
                    ));
                }
                nft::Policy::Via {
                    ip,
                    to_tap: netw::tap_name(&target.id),
                    to: target.ip,
                    host: gateway.to_string(),
                    siblings: r.egress.siblings,
                }
            }
            _ => nft::Policy::None { ip },
        };
        Ok(Some((gateway, p)))
    }

    /// How the resolver answers a machine under `policy`: internal names only when the policy
    /// keeps it inside, forwarded otherwise; no policy is open with nothing to limit. A machine
    /// the resolver has no registration for is dropped (ADR 0015).
    fn source_for(policy: Option<&nft::Policy>) -> Source {
        match policy {
            Some(p) if p.internal_only() => Source::Inside,
            _ => Source::Open,
        }
    }

    /// Registers the machine at `ip` as `how` before its tables or its link change, unless
    /// that lifts a restriction the tables still hold (open over inside): that waits for
    /// `dns_settle`. Returns what it held, for `dns_undo` when the change is refused.
    fn dns_enter(&self, gateway: Ipv4Addr, ip: &str, how: Source) -> Option<Source> {
        let ip = ip.parse().ok()?;
        let before = self.inner.dns.source_of(gateway, ip);
        if !(before == Some(Source::Inside) && how == Source::Open) {
            self.inner.dns.source(gateway, ip, Some(how));
        }
        before
    }

    fn dns_settle(&self, gateway: Ipv4Addr, ip: &str, how: Source) {
        if let Ok(ip) = ip.parse() {
            self.inner.dns.source(gateway, ip, Some(how));
        }
    }

    fn dns_undo(&self, gateway: Ipv4Addr, ip: &str, before: Option<Source>) {
        if let Ok(ip) = ip.parse() {
            self.inner.dns.source(gateway, ip, before);
        }
    }

    /// Records a policy the tables hold already, or are about to hold (rendered at start).
    fn hold_policy(&self, id: &str, gateway: Ipv4Addr, p: nft::Policy) {
        self.inner
            .policies
            .lock()
            .unwrap()
            .insert(id.into(), (gateway, p));
    }

    pub(super) async fn replace_policy(
        &self,
        id: &str,
        new: Option<(Ipv4Addr, nft::Policy)>,
    ) -> Result<()> {
        let namespace = self.entry(id)?.snapshot().namespace;
        self.execution_mutation(
            &namespace,
            execution_fence::MutationMode::Broaden,
            self.replace_policy_unfenced(id, new),
        )
        .await
    }

    pub(super) async fn activate_clone_network(&self, r: &Record) -> Result<()> {
        let tag = self.prepare_egress_attachment(&r.id)?;
        self.execution_mutation(
            &r.namespace,
            execution_fence::MutationMode::Broaden,
            self.activate_clone_network_unfenced(r, tag),
        )
        .await
    }

    pub(super) async fn attach_network(
        &self,
        r: &Record,
        namespace: &Namespace,
        new: Option<(Ipv4Addr, nft::Policy)>,
    ) -> Result<String> {
        let tag = self.prepare_egress_attachment(&r.id)?;
        self.execution_mutation(
            &r.namespace,
            execution_fence::MutationMode::Broaden,
            self.attach_network_unfenced(r, namespace, new, tag),
        )
        .await
    }

    pub(super) async fn unplug(&self, id: &str, ip: &str) -> Result<()> {
        let namespace = self.entry(id)?.snapshot().namespace;
        self.execution_revocation(&namespace, self.unplug_unfenced(id, ip))
            .await
    }

    /// Changes a running machine's policy. From one policy to another is one transaction,
    /// so there is no moment with neither, and a refusal leaves the old one; the resolver
    /// takes a machine kept inside before the tables change and lets it out after.
    async fn replace_policy_unfenced(
        &self,
        id: &str,
        new: Option<(Ipv4Addr, nft::Policy)>,
    ) -> Result<()> {
        let held = self.inner.policies.lock().unwrap().get(id).cloned();
        let Some((gateway, p)) = new.as_ref().or(held.as_ref()) else {
            return Ok(());
        };
        let (gateway, ip) = (*gateway, p.ip().to_string());
        let how = Self::source_for(new.as_ref().map(|(_, p)| p));
        let before = self.dns_enter(gateway, &ip, how);
        let tables = match (&held, &new) {
            (Some((_, old)), Some((_, p))) if old != p => self.inner.net.swap_policy(old, p).await,
            (None, Some((_, p))) => self.inner.net.set_policy(p).await,
            (Some((_, old)), None) => self.inner.net.unset_policy(old).await,
            _ => Ok(()),
        };
        if let Err(err) = tables {
            self.dns_undo(gateway, &ip, before);
            return Err(err);
        }
        self.dns_settle(gateway, &ip, how);
        let mut policies = self.inner.policies.lock().unwrap();
        match new {
            Some((gateway, p)) => policies.insert(id.into(), (gateway, p)),
            None => policies.remove(id),
        };
        Ok(())
    }

    /// Atomic network admission. The resolver registers the machine before its link goes up,
    /// and puts it back as it was when the activation is refused.
    async fn activate_clone_network_unfenced(&self, r: &Record, tag: Option<u32>) -> Result<()> {
        let policy = self.policy_for(r)?;
        let gateway = self
            .namespace_of(&r.namespace)
            .map(|t| t.subnet.gateway())
            .or(policy.as_ref().map(|(gateway, _)| *gateway));
        let how = Self::source_for(policy.as_ref().map(|(_, p)| p));
        let before = gateway.and_then(|gateway| self.dns_enter(gateway, &r.ip, how));
        let result = self
            .inner
            .net
            .activate_quarantined(
                &r.id,
                &netw::bridge_name(r.subnet_index),
                &r.ip,
                policy.as_ref().map(|(_, p)| p),
                tag,
            )
            .await;
        match (result, gateway) {
            (Ok(()), gateway) => {
                self.entry(&r.id)?.admit_connections();
                if let Some(gateway) = gateway {
                    self.dns_settle(gateway, &r.ip, how);
                }
                if let Some((gateway, policy)) = policy {
                    self.hold_policy(&r.id, gateway, policy);
                }
                Ok(())
            }
            (Err(err), gateway) => {
                if let Some(gateway) = gateway {
                    self.dns_undo(gateway, &r.ip, before);
                }
                Err(err)
            }
        }
    }

    async fn attach_network_unfenced(
        &self,
        r: &Record,
        namespace: &Namespace,
        new: Option<(Ipv4Addr, nft::Policy)>,
        tag: Option<u32>,
    ) -> Result<String> {
        let held = self.inner.policies.lock().unwrap().get(&r.id).cloned();
        let gateway = namespace.subnet.gateway();
        let how = Self::source_for(new.as_ref().map(|(_, p)| p));
        let before = self.dns_enter(gateway, &r.ip, how);
        let result = self
            .inner
            .net
            .attach(
                &r.id,
                &netw::bridge_name(namespace.rec.subnet_index),
                &r.ip,
                held.as_ref().map(|(_, p)| p),
                new.as_ref().map(|(_, p)| p),
                r.boots == 0,
                tag,
                self.tap_owner(r),
            )
            .await;
        if result.is_ok() {
            if let Ok(entry) = self.entry(&r.id) {
                entry.admit_connections();
            }
            self.dns_settle(gateway, &r.ip, how);
            self.inner.policies.lock().unwrap().remove(&r.id);
            if let Some((gateway, policy)) = new {
                self.hold_policy(&r.id, gateway, policy);
            }
        } else {
            self.dns_undo(gateway, &r.ip, before);
        }
        result
    }

    /// Revoke membership and policy before the address can be released or reused.
    async fn unplug_unfenced(&self, id: &str, ip: &str) -> Result<()> {
        let entry = self.entry(id).map_err(anyhow::Error::from)?;
        let rec = entry.snapshot();
        let tag = entry.egress_attachment.lock().unwrap().owned();
        let held = self.inner.policies.lock().unwrap().get(id).cloned();
        // Signalled first, so that a connection ending as the link goes is one to reset, and
        // awaited after, whether or not the removal succeeded (ADR 0196).
        entry.connections.send_replace(false);
        let detached = self
            .inner
            .net
            .detach(
                id,
                &netw::bridge_name(rec.subnet_index),
                ip,
                held.as_ref().map(|(_, p)| p),
                tag,
            )
            .await;
        entry.connections.closed().await;
        if let Err(error) = detached {
            tracing::warn!(machine = id, ip, err = %error, "network revocation failed; address retained");
            return Err(error);
        }
        if rec.is_gateway() && rec.gateway_policy.is_some() {
            // The address may serve another machine next: nothing of it stays gated.
            self.inner.net.gateway_gate(ip, false).await?;
            *entry.gateway_proof.lock().unwrap() = None;
        }
        let gateway = held.as_ref().map(|(gateway, _)| *gateway).or_else(|| {
            self.namespace_of(&rec.namespace)
                .map(|t| t.subnet.gateway())
        });
        if let Some(gateway) = gateway {
            self.dns_undo(gateway, ip, None);
        }
        self.inner.policies.lock().unwrap().remove(id);
        if let Some(tag) = tag {
            let current = entry.rec.lock().unwrap();
            let mut attachment = entry.egress_attachment.lock().unwrap();
            if attachment.owned() == Some(tag) {
                *attachment = if current.state == state::RUNNING && current.egress_tag == Some(tag)
                {
                    egress::Attachment::Restorable(tag)
                } else {
                    egress::Attachment::None
                };
            }
        }
        Ok(())
    }

    /// Republishes a namespace's names on its gateway.
    pub(super) fn refresh_dns(&self, t: &Namespace) {
        self.inner
            .dns
            .set(t.subnet.gateway(), self.namespace_dns_names(&t.rec.id));
    }

    pub(super) fn namespace_dns_names(&self, namespace: &str) -> HashMap<String, Ipv4Addr> {
        let mut names: HashMap<String, Ipv4Addr> = HashMap::new();
        for e in self.inner.machines.lock().unwrap().values() {
            let r = e.rec.lock().unwrap();
            if r.namespace != namespace
                || !self.assignment_publication_allowed(&r, e.identity_trusted.load(Relaxed))
                || (r.launch_identity.is_some()
                    && r.clone_origin
                        .as_ref()
                        .is_some_and(|origin| origin.stage != templates::CloneStage::Active))
            {
                continue;
            }
            if let Ok(ip) = r.ip.parse::<Ipv4Addr>() {
                names.insert(r.hostname(), ip);
                names.insert(r.machine_host(), ip);
            }
        }
        names
    }
}

pub(super) fn startup_egress_bindings(records: &[Record]) -> Vec<egress::Binding> {
    egress::unique_bindings(records.iter().filter(|record| record.live_network()))
}

fn checked_via_target(
    id: &str,
    target: Option<Record>,
    namespace: &str,
    me: &str,
) -> Result<Record, MError> {
    if id == me {
        return Err(invalid("egress.via names the machine itself"));
    }
    let target = target
        .filter(|record| record.state != state::DESTROYING)
        .ok_or_else(|| invalid(format!("egress.via {id}: no such machine")))?;
    if target.namespace != namespace {
        return Err(invalid(format!(
            "egress.via {id}: a machine of another namespace"
        )));
    }
    Ok(target)
}

/// A namespace's subnet index, held out of `free_namespace_subnet` until dropped.
struct Reservation<'a> {
    held: &'a Mutex<HashMap<String, u32>>,
    id: String,
    release: bool,
}

impl<'a> Reservation<'a> {
    fn take(held: &'a Mutex<HashMap<String, u32>>, id: &str, index: u32) -> Self {
        held.lock().unwrap().insert(id.to_string(), index);
        Self {
            held,
            id: id.to_string(),
            release: true,
        }
    }

    /// A failed or cancelled fenced effect may have changed the network.
    fn retain_on_drop(&mut self) {
        self.release = false;
    }

    fn release_on_drop(&mut self) {
        self.release = true;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.release {
            self.held.lock().unwrap().remove(&self.id);
        }
    }
}

impl Entry {
    /// Admits holds again: the machine is on the network.
    fn admit_connections(&self) {
        self.connections
            .send_if_modified(|admitted| !std::mem::replace(admitted, true));
    }
}
