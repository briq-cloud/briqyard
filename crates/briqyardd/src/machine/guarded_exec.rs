//! Scoped execution never uses the administrator route or wakes a machine.
use super::execution_resources::ExecutionResourceScope;
use super::*;

pub struct GuardedManager(Manager);

impl GuardedManager {
    pub fn new(manager: Manager) -> Self {
        Self(manager)
    }
}

impl std::ops::Deref for GuardedManager {
    type Target = Manager;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

use crate::{
    api::execution::context::{AdmissionTurns, RequestIdentity},
    guestc::guarded_operations::{GuardedOperations, OriginalIntent},
};
use api::execution::{
    self as access,
    admission::{HostOperationPolicy, HostOwnership, Journal, PreparedAdmission, Status},
    DispatchContext, Operation, Target, Trust,
};

/// Exact request from the authenticated ownership installer, before a grant or
/// operation permit exists. The installer keeps its revision fence until ACK.
pub struct ExecutionProtectionRequest<'a> {
    pub admission: &'a str,
    pub expires_at_ms: u64,
    pub scope: ExecutionResourceScope<'a>,
    pub subject: &'a str,
    pub resources: &'a [Target],
    pub resource_revision: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionProtectionReceipt {
    pub admission: String,
    pub expires_at_ms: u64,
    pub targets: Vec<Target>,
    pub resource_revision: String,
}

pub struct ScopedCredentials<'a> {
    pub grant: &'a str,
    pub permit: &'a str,
    pub allocations: &'a [&'a str],
}

/// Independently installed binding and discovery seeds. Submitted credentials must
/// never supply either part of this trusted context.
pub struct ScopedExecutionContext<'a> {
    pub binding: &'a DispatchContext<'a>,
    pub scope: ExecutionResourceScope<'a>,
}

#[cfg(test)]
pub struct RenewableDispatch<'a> {
    pub guard: tokio::sync::RwLockReadGuard<'a, ()>,
    pub registry: Arc<crate::guestc::guarded_operations::GuardedOperations>,
    pub policy: access::admission::HostOperationPolicy,
}

pub struct ChannelDispatch<'a> {
    pub guard: tokio::sync::RwLockReadGuard<'a, ()>,
    pub registry: Arc<GuardedOperations>,
    pub policy: Option<HostOperationPolicy>,
    pub admission: &'a AdmissionTurns,
    pub request: RequestIdentity,
    pub prepared: PreparedAdmission,
}

struct DispatchControl<'a> {
    guard: Option<tokio::sync::RwLockReadGuard<'a, ()>>,
    registry: Arc<GuardedOperations>,
    policy: Option<HostOperationPolicy>,
    original: Option<(&'a AdmissionTurns, RequestIdentity, PreparedAdmission)>,
}

impl GuardedManager {
    pub async fn execution_public_members(
        &self,
        resources: &access::ResourceSet,
        team: &str,
        journal: &tokio::sync::Mutex<Journal>,
    ) -> Result<Vec<access::PublicResource>, MError> {
        let mut public = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for target in &resources.resources {
            let e = self.entry(&target.machine)?;
            let record = {
                let _turn = e.lock.lock().await;
                let ledger = journal.lock().await;
                self.scoped_journal(&ledger)?;
                if self.scoped_target(&e, ledger.instance())? != *target {
                    return Err(MError::Conflict("execution closure member changed".into()));
                }
                e.snapshot()
            };
            if let Some(id) = record.metadata.get("briq_id") {
                if record.metadata.get("team").map(String::as_str) != Some(team)
                    || !ids.insert(id.clone())
                {
                    return Err(MError::Conflict(
                        "public execution ownership changed".into(),
                    ));
                }
                public.push(access::PublicResource {
                    id: id.clone(),
                    target: target.clone(),
                });
            } else if self
                .gateway_of(&target.namespace)
                .as_ref()
                .map(|g| g.snapshot().id)
                != Some(target.machine.clone())
            {
                return Err(MError::Conflict("unclassified execution dependency".into()));
            }
        }
        Ok(public)
    }
    pub async fn resolve_execution_public_seed(
        &self,
        seed: &access::PublicSeed,
        journal: &tokio::sync::Mutex<Journal>,
    ) -> Result<Target, MError> {
        let e = self.entry(&seed.machine)?;
        let _turn = e.lock.lock().await;
        let ledger = journal.lock().await;
        self.scoped_journal(&ledger)?;
        let target = self.scoped_target(&e, ledger.instance())?;
        let record = e.snapshot();
        if record.metadata.get("briq_id") != Some(&seed.id)
            || record.metadata.get("team") != Some(&seed.team)
            || record.namespace != seed.namespace
            || seed
                .expected_version
                .is_some_and(|v| target.placement != format!("version-{v}"))
        {
            return Err(MError::Conflict("public execution seed changed".into()));
        }
        Ok(target)
    }
    /// Resolve the complete closure from installed seeds, then classify every member.
    /// A missing public identity does not make a machine native: only the host's
    /// registered namespace gateway is a supported native dependency.
    pub async fn verify_execution_ownership(
        &self,
        owner: &HostOwnership,
        journal: &tokio::sync::Mutex<Journal>,
    ) -> Result<access::ResourceSet, MError> {
        if owner.public_seeds.is_empty()
            || !owner.public_seeds.contains(&owner.primary)
            || owner.public_resources.len() > access::MAX_RESOURCES
        {
            return Err(invalid("invalid installed public execution scope"));
        }
        let scope = ExecutionResourceScope {
            primary: &owner.primary,
            required: &owner.public_seeds,
        };
        let discovered = self.execution_resources(scope, journal).await?;
        if discovered != owner.resource_set {
            return Err(MError::Conflict(
                "execution ownership closure changed".into(),
            ));
        }
        let mut mapped = std::collections::BTreeSet::new();
        let mut public_ids = std::collections::BTreeSet::new();
        for public in &owner.public_resources {
            if !mapped.insert(public.target.machine.clone())
                || !public_ids.insert(public.id.clone())
                || public.id.is_empty()
                || !discovered.resources.contains(&public.target)
            {
                return Err(invalid("invalid installed public execution mapping"));
            }
            let e = self.entry(&public.target.machine)?;
            let _turn = e.lock.lock().await;
            let ledger = journal.lock().await;
            self.scoped_journal(&ledger)?;
            if self.scoped_target(&e, ledger.instance())? != public.target {
                return Err(MError::Conflict("public execution run changed".into()));
            }
            let record = e.snapshot();
            if record.metadata.get("briq_id") != Some(&public.id)
                || record.metadata.get("team") != Some(&owner.team)
                || record.namespace != public.target.namespace
                || (public.target == owner.primary && public.id != owner.subject)
            {
                return Err(MError::Conflict(
                    "public execution ownership changed".into(),
                ));
            }
        }
        for resource in &discovered.resources {
            if mapped.contains(&resource.machine) {
                continue;
            }
            let gateway = self
                .gateway_of(&resource.namespace)
                .ok_or_else(|| MError::Conflict("unclassified execution dependency".into()))?;
            if gateway.snapshot().id != resource.machine {
                return Err(MError::Conflict("unclassified execution dependency".into()));
            }
            if gateway.snapshot().metadata.contains_key("briq_id") {
                return Err(MError::Conflict(
                    "public execution dependency omitted".into(),
                ));
            }
        }
        for seed in &owner.public_seeds {
            if !mapped.contains(&seed.machine) {
                return Err(invalid("unmapped public execution seed"));
            }
        }
        if self
            .execution_public_members(&discovered, &owner.team, journal)
            .await?
            != owner.public_resources
        {
            return Err(MError::Conflict("public execution mapping changed".into()));
        }
        Ok(discovered)
    }
    /// Install a pre-permit idle bound on every exact local run. The trusted caller
    /// retains its ownership revision fence across this call. This receipt alone
    /// does not freeze membership or authorize descriptor issuance.
    pub async fn protect_execution_resources(
        &self,
        request: ExecutionProtectionRequest<'_>,
        journal: &tokio::sync::Mutex<Journal>,
        _clock_uncertainty_seconds: u64,
    ) -> Result<ExecutionProtectionReceipt, MError> {
        self.validate_execution_scope(request.scope)?;
        let targets = request.resources;
        if targets.is_empty() || targets.len() > access::MAX_RESOURCES {
            return Err(invalid("invalid execution protection resources"));
        }
        let mut ordered = targets.iter().collect::<Vec<_>>();
        ordered.sort_by(|a, b| a.machine.cmp(&b.machine));
        if ordered
            .windows(2)
            .any(|pair| pair[0].machine == pair[1].machine)
            || ordered.iter().any(|t| t.host != self.inner.host_id)
        {
            return Err(MError::Conflict(
                "execution protection requires distinct local runs".into(),
            ));
        }
        let entries = ordered
            .iter()
            .map(|t| self.entry(&t.machine))
            .collect::<Result<Vec<_>, _>>()?;
        let locks = entries.iter().map(|e| e.lock.clone()).collect::<Vec<_>>();
        let _turns = tokio::time::timeout(Duration::from_secs(10), local_turns(&locks))
            .await
            .map_err(|_| MError::Conflict("execution resources remain busy".into()))?;
        let ledger = journal.lock().await;
        self.scoped_journal(&ledger)?;
        for (target, entry) in ordered.iter().zip(&entries) {
            if self.scoped_target(entry, ledger.instance())? != **target {
                return Err(MError::Conflict("execution target changed".into()));
            }
        }
        let entry = entries
            .iter()
            .find(|e| e.snapshot().id == request.scope.primary.machine)
            .ok_or_else(|| invalid("execution target missing from resources"))?;
        if !targets.contains(request.scope.primary) {
            return Err(invalid("execution primary target missing from resources"));
        }
        if entry.snapshot().metadata.get("briq_id").map(String::as_str) != Some(request.subject) {
            return Err(MError::Conflict("execution subject changed".into()));
        }
        let sample = access::clock::ClockSample::read()
            .ok_or_else(|| invalid("qualified execution clock unavailable"))?;
        let now_ms = u128::from(
            sample
                .upper_ms()
                .ok_or_else(|| invalid("execution clock range"))?,
        );
        let expires_at_ms = request.expires_at_ms;
        if u128::from(expires_at_ms) <= now_ms
            || u128::from(expires_at_ms) > now_ms + u128::from(access::MAX_COMMAND_SECONDS) * 1000
        {
            return Err(invalid("execution protection interval exceeds policy"));
        }
        let snapshot = self.execution_namespace_snapshot(targets)?;
        self.validate_execution_set_locked(
            request.scope,
            targets,
            request.resource_revision,
            ledger.instance(),
        )?;
        let ends = self
            .inner
            .execution_fence
            .lock()
            .unwrap()
            .protect(
                &self.inner.store,
                &snapshot,
                expires_at_ms,
                execution_mutations::execution_now_ms()?,
            )
            .map_err(|_| MError::Conflict("execution namespace protection unresolved".into()))?;
        {
            let mut idle = self.inner.idle_protection.lock().unwrap();
            idle.accept(&self.inner.store, request.admission, targets, expires_at_ms)
                .map_err(|_| {
                    MError::Conflict("execution protection persistence unresolved".into())
                })?;
            idle.note_end(request.admission, ends);
        }
        // A successful fsync is followed by a final live identity check while every
        // lifecycle turn remains held. No ACK can refer to a replaced run.
        for (target, entry) in ordered.iter().zip(&entries) {
            if self.scoped_target(entry, ledger.instance())? != **target {
                return Err(MError::Conflict(
                    "execution target changed after protection".into(),
                ));
            }
        }
        if entry.snapshot().metadata.get("briq_id").map(String::as_str) != Some(request.subject) {
            return Err(MError::Conflict(
                "execution subject changed after protection".into(),
            ));
        }
        self.validate_execution_set_locked(
            request.scope,
            targets,
            request.resource_revision,
            ledger.instance(),
        )?;
        Ok(ExecutionProtectionReceipt {
            admission: request.admission.into(),
            expires_at_ms,
            targets: targets.to_vec(),
            resource_revision: request.resource_revision.into(),
        })
    }
    /// Read-only discovery of one actual run. Lifecycle callers must hold the same
    /// machine lock while using this value for admission. Events invalidate placement
    /// conservatively; it is never inferred from a reusable logical machine ID.
    pub async fn execution_target(
        &self,
        id: &str,
        journal: &tokio::sync::Mutex<Journal>,
    ) -> Result<Target, MError> {
        let e = self.entry(id)?;
        let _turn = e.lock.lock().await;
        let ledger = journal.lock().await;
        self.scoped_journal(&ledger)?;
        self.scoped_target(&e, ledger.instance())
    }

    /// Caller retains the primary lifecycle lock, but never the journal mutex during I/O.
    pub(super) async fn require_renewable_guest(
        &self,
        entry: &Entry,
        target: &Target,
        instance: &str,
    ) -> Result<(), MError> {
        if self.scoped_target(entry, instance)? != *target {
            return Err(MError::Conflict("execution target changed".into()));
        }
        let sock = entry
            .live
            .lock()
            .unwrap()
            .as_ref()
            .ok_or_else(|| invalid("no live execution identity"))?
            .vsock
            .clone();
        let pong = tokio::time::timeout(Duration::from_secs(10), self.inner.guest.ping(&sock))
            .await
            .map_err(|_| MError::Conflict("renewable guest capability timeout".into()))?
            .map_err(not_running_if_unreachable)?;
        if self.scoped_target(entry, instance)? != *target {
            return Err(MError::Conflict("execution target changed".into()));
        }
        if pong.kind != "pong" || !pong.exec_renewable_v1 {
            return Err(MError::Conflict(
                "running guest does not support exec_renewable_v1".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn scoped_journal(&self, journal: &Journal) -> Result<(), MError> {
        journal
            .owned()
            .map_err(|_| invalid("execution journal unavailable"))?;
        if journal.role() != &access::admission::Role::Host(self.inner.host_id.clone()) {
            return Err(invalid("execution journal belongs to another host"));
        }
        Ok(())
    }

    pub(super) fn scoped_target(
        &self,
        e: &Entry,
        admission_instance: &str,
    ) -> Result<Target, MError> {
        let record = e.snapshot();
        self.ordinary_operation(&record)?;
        if record.state != state::RUNNING || *e.removed.lock().unwrap() {
            return Err(MError::NotRunning(
                "scoped execution requires the live run".into(),
            ));
        }
        let live = e
            .live
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| MError::NotRunning("no live execution identity".into()))?;
        let incarnation = live
            .incarnation
            .as_ref()
            .ok_or_else(|| MError::Conflict("execution process identity unavailable".into()))?;
        // Positive live kernel evidence, never an old record or a process ID alone.
        if *live.exited.borrow()
            || fc::Incarnation::read(live.pid).as_ref() != Some(incarnation)
            || record.boot_incarnation.as_ref() != Some(incarnation)
        {
            return Err(MError::Conflict(
                "execution process identity changed".into(),
            ));
        }
        Ok(Target {
            host: self.inner.host_id.clone(),
            machine: record.id,
            namespace: record.namespace,
            run: access::process_run_id(
                &incarnation.host_boot_id,
                incarnation.pid,
                incarnation.start_ticks,
                admission_instance,
            ),
            placement: format!("version-{}", record.version),
        })
    }

    /// The ownership snapshot must be from the authenticated metadata installer, never
    /// assembled by copying the submitted grant. The caller retains its revision fence
    /// through this call. The host checks every frozen local run itself before dispatch.
    #[cfg(test)]
    pub async fn scoped_exec(
        &self,
        request: api::ExecRequest,
        credentials: ScopedCredentials<'_>,
        trust: &Trust<'_>,
        installed: ScopedExecutionContext<'_>,
        journal: &tokio::sync::Mutex<Journal>,
        clock_uncertainty_seconds: u64,
    ) -> Result<api::ExecResult, MError> {
        self.scoped_exec_inner(
            request,
            credentials,
            trust,
            installed,
            journal,
            clock_uncertainty_seconds,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub async fn renewable_scoped_exec(
        &self,
        request: api::ExecRequest,
        credentials: ScopedCredentials<'_>,
        trust: &Trust<'_>,
        installed: ScopedExecutionContext<'_>,
        journal: &tokio::sync::Mutex<Journal>,
        clock_uncertainty_seconds: u64,
        renewable: RenewableDispatch<'_>,
    ) -> Result<api::ExecResult, MError> {
        self.scoped_exec_inner(
            request,
            credentials,
            trust,
            installed,
            journal,
            clock_uncertainty_seconds,
            Some(DispatchControl {
                guard: Some(renewable.guard),
                registry: renewable.registry,
                policy: Some(renewable.policy),
                original: None,
            }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn channel_scoped_exec(
        &self,
        request: api::ExecRequest,
        credentials: ScopedCredentials<'_>,
        trust: &Trust<'_>,
        installed: ScopedExecutionContext<'_>,
        journal: &tokio::sync::Mutex<Journal>,
        clock_uncertainty_seconds: u64,
        channel: ChannelDispatch<'_>,
    ) -> Result<api::ExecResult, MError> {
        self.scoped_exec_inner(
            request,
            credentials,
            trust,
            installed,
            journal,
            clock_uncertainty_seconds,
            Some(DispatchControl {
                guard: Some(channel.guard),
                registry: channel.registry,
                policy: channel.policy,
                original: Some((channel.admission, channel.request, channel.prepared)),
            }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn scoped_exec_inner(
        &self,
        request: api::ExecRequest,
        credentials: ScopedCredentials<'_>,
        trust: &Trust<'_>,
        installed: ScopedExecutionContext<'_>,
        journal: &tokio::sync::Mutex<Journal>,
        clock_uncertainty_seconds: u64,
        mut control: Option<DispatchControl<'_>>,
    ) -> Result<api::ExecResult, MError> {
        let ScopedExecutionContext {
            binding: context,
            scope,
        } = installed;
        if context.operation != Operation::Exec
            || context.resource_set.resources.is_empty()
            || context.resource_set.resources.len() > access::MAX_RESOURCES
        {
            return Err(invalid("unsupported scoped operation"));
        }
        if context.target != scope.primary {
            return Err(invalid("installed execution primary changed"));
        }
        self.validate_execution_scope(scope)?;
        self.own_entry(&context.target.machine)?;
        // Stable order is shared by every scoped operation. Stop/move/restore already
        // use these lifecycle locks. Remote frozen members need a distributed fence;
        // that capability is deliberately unavailable in this first local boundary.
        let mut resources = context.resource_set.resources.iter().collect::<Vec<_>>();
        resources.sort_by(|a, b| a.machine.cmp(&b.machine));
        if resources.windows(2).any(|r| r[0].machine == r[1].machine)
            || resources.iter().any(|r| r.host != self.inner.host_id)
        {
            return Err(MError::Conflict(
                "frozen execution resources require local authority".into(),
            ));
        }
        let entries = resources
            .iter()
            .map(|r| self.entry(&r.machine))
            .collect::<Result<Vec<_>, _>>()?;
        let locks = entries.iter().map(|e| e.lock.clone()).collect::<Vec<_>>();
        let turns = tokio::time::timeout(Duration::from_secs(10), local_turns(&locks))
            .await
            .map_err(|_| MError::Conflict("execution resources remain busy".into()))?;
        let mut ledger = journal.lock().await;
        self.scoped_journal(&ledger)?;
        let original = control.as_ref().and_then(|c| c.original.as_ref());
        let check_original = |ledger: &Journal| -> Result<(), MError> {
            if let Some((admission, request, prepared)) = original {
                admission
                    .current(request, ledger)
                    .map_err(|_| invalid("execution request context changed"))?;
                if ledger
                    .prepared(&prepared.admission)
                    .map_err(|_| invalid("original dispatch unavailable"))?
                    != Some(prepared)
                {
                    return Err(invalid("original dispatch changed"));
                }
            }
            Ok(())
        };
        check_original(&ledger)?;
        for (resource, e) in resources.iter().zip(&entries) {
            if self.scoped_target(e, ledger.instance())? != **resource {
                return Err(MError::Conflict("execution target changed".into()));
            }
        }
        let entry = entries
            .iter()
            .find(|e| e.snapshot().id == context.target.machine)
            .ok_or_else(|| invalid("execution target missing from frozen resources"))?;
        // The external identity is bound to the host's operator-owned machine metadata.
        if entry.snapshot().metadata.get("briq_id").map(String::as_str) != Some(context.subject) {
            return Err(MError::Conflict("execution subject changed".into()));
        }
        let sample = access::clock::ClockSample::read()
            .ok_or_else(|| invalid("qualified execution clock unavailable"))?;
        let clock = sample
            .interval()
            .ok_or_else(|| invalid("execution clock range"))?;
        let bundle = access::verify_bundle(
            credentials.grant,
            credentials.permit,
            credentials.allocations,
            trust,
            clock,
            context,
        )
        .map_err(|_| invalid("execution credentials refused"))?;
        if let Some((_, request, prepared)) = original {
            if !request.execution()
                || !prepared.dispatched
                || prepared.admission != bundle.permit().admission
                || prepared.permit_digest != access::token_digest(credentials.permit)
            {
                return Err(invalid("execution credentials changed after dispatch"));
            }
        }
        let policy = control.as_ref().and_then(|c| c.policy.as_ref());
        let renewable = policy.is_some();
        if bundle.permit().limits.execution_mode.is_some() != renewable {
            return Err(invalid(
                "scoped execution mode requires its exact dispatch path",
            ));
        }
        if renewable {
            let instance = ledger.instance().to_owned();
            drop(ledger);
            self.require_renewable_guest(entry, context.target, &instance)
                .await?;
            ledger = journal.lock().await;
            self.scoped_journal(&ledger)?;
            check_original(&ledger)?;
            if ledger.instance() != instance {
                return Err(invalid("execution journal instance changed"));
            }
            for (resource, e) in resources.iter().zip(&entries) {
                if self.scoped_target(e, ledger.instance())? != **resource {
                    return Err(MError::Conflict("execution target changed".into()));
                }
            }
        }
        let digest = access::exec_request_digest(&request, &bundle.permit().limits)
            .map_err(|_| invalid("execution request exceeds its authority"))?;
        if digest != context.request_digest {
            return Err(invalid("execution request commitment mismatch"));
        }
        let mut deadline = guestc::CommandDeadline::from_sample(bundle.permit().exp, &sample)
            .map_err(not_running_if_unreachable)?;
        let snapshot = self.execution_namespace_snapshot(&context.resource_set.resources)?;
        self.validate_execution_set_locked(
            scope,
            &context.resource_set.resources,
            &context.resource_set.revision,
            ledger.instance(),
        )?;
        if execution_mutations::execution_resource_revision(
            &context.resource_set.resources,
            &snapshot,
        )? != context.resource_set.revision
            || !self
                .inner
                .execution_fence
                .lock()
                .unwrap()
                .check_protected(
                    &snapshot,
                    bundle
                        .permit()
                        .exp
                        .checked_mul(1000)
                        .ok_or_else(|| invalid("execution deadline exceeds range"))?,
                    execution_mutations::execution_now_ms()?,
                )
                .map_err(|_| MError::Conflict("execution namespace protection unresolved".into()))?
        {
            return Err(MError::Conflict(
                "execution namespace generation or protection changed".into(),
            ));
        }
        let initial_active = if let Some(policy) = policy {
            let sample = access::clock::ClockSample::read()
                .ok_or_else(|| invalid("qualified execution clock unavailable"))?;
            let started_at_ms: u64 = sample
                .wall
                .as_millis()
                .try_into()
                .map_err(|_| invalid("execution clock range"))?;
            if ledger
                .operation_policy(&bundle.permit().grant_digest)
                .map_err(|_| invalid("operation policy unavailable"))?
                != Some(policy)
                || policy.host_instance != ledger.instance()
            {
                return Err(invalid("operation policy unavailable"));
            }
            let binding = access::ActiveOperationBinding {
                operation_id: bundle.permit().admission.clone(),
                admission: bundle.permit().admission.clone(),
                grant_digest: bundle.permit().grant_digest.clone(),
                permit_digest: access::token_digest(credentials.permit),
                request_digest: digest,
                authority: bundle.permit().authority.clone(),
                authority_epoch: bundle.permit().authority_epoch.clone(),
                host_instance: ledger.instance().into(),
                ownership: policy.ownership.clone(),
                ownership_generation: policy.ownership_generation,
                policy_revision: policy.policy_revision.clone(),
                delegation: policy.delegation.clone(),
                delegation_version: policy.delegation_version,
                principal: bundle.grant().principal.clone(),
                source: bundle.grant().source.clone(),
                team: bundle.grant().team.clone(),
                subject: bundle.grant().subject.clone(),
                metadata_revision: bundle.grant().metadata_revision.clone(),
                target: context.target.clone(),
                resource_set: context.resource_set.clone(),
                limits: bundle.permit().limits.clone(),
                guest_timeout_ms: request.timeout_ms,
                started_at_ms,
                operation_deadline_ms: started_at_ms
                    .checked_add(access::MAX_OPERATION_MILLIS)
                    .ok_or_else(|| invalid("operation envelope range"))?,
            };
            let protection = ledger
                .protection(&bundle.grant().idle.admission)
                .map_err(|_| invalid("operation protection unavailable"))?
                .cloned()
                .ok_or_else(|| invalid("operation protection unavailable"))?;
            self.inner
                .idle_protection
                .lock()
                .unwrap()
                .require_renewable(&self.inner.store, &protection.admission)
                .map_err(|_| invalid("renewable recovery protection unavailable"))?;
            let operation_deadline = tokio::time::Instant::from_std(sample.monotonic)
                + Duration::from_millis(
                    binding
                        .operation_deadline_ms
                        .checked_sub(
                            sample
                                .upper_ms()
                                .ok_or_else(|| invalid("operation clock range"))?,
                        )
                        .ok_or_else(|| invalid("operation envelope elapsed"))?,
                );
            self.inner
                .idle_protection
                .lock()
                .unwrap()
                .note_end(&protection.admission, operation_deadline.into_std());
            Some((binding, protection, operation_deadline))
        } else {
            None
        };
        let active_owner = control
            .as_ref()
            .map(|control| {
                control.registry.reserve(
                    &bundle.permit().admission,
                    original.map(|(_, request, prepared)| OriginalIntent {
                        request: request.clone(),
                        dispatched: prepared.clone(),
                        permit: bundle.permit().clone(),
                    }),
                )
            })
            .transpose()
            .map_err(not_running_if_unreachable)?;
        ledger
            .consume(&bundle, execution_clock(clock_uncertainty_seconds)?)
            .map_err(|_| MError::Conflict("execution admission refused; query status".into()))?;
        let operation_deadline = initial_active.as_ref().map(|(_, _, deadline)| *deadline);
        if let Some((binding, protection, _)) = initial_active {
            ledger
                .record_consumed_operation(
                    &bundle,
                    binding,
                    protection,
                    execution_clock(clock_uncertainty_seconds)?,
                )
                .map_err(|_| invalid("consumed operation persistence unresolved"))?;
        }
        let in_use = entries
            .iter()
            .map(|e| InUse::new(e.clone()))
            .collect::<Vec<_>>();
        let live = entry
            .live
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| MError::NotRunning("execution run ended".into()))?;
        // Recheck after synchronous durable I/O; timeout_at alone polls its inner
        // future before deciding that its deadline has passed.
        deadline.refresh().map_err(|_| {
            MError::Conflict("execution admission consumed after expiry; outcome unresolved".into())
        })?;
        let remaining_ms = deadline
            .remaining()
            .map_err(not_running_if_unreachable)?
            .as_millis()
            .min(u64::MAX as u128) as u64;
        if remaining_ms == 0 {
            return Err(invalid("execution authority expired"));
        }
        let greq = guest::Request {
            op: if renewable {
                "exec_renewable_v1"
            } else {
                "exec"
            }
            .into(),
            cmd: request.cmd,
            env: request.env,
            cwd: request.cwd,
            stdin: request.stdin.into_bytes(),
            timeout_ms: if renewable {
                request.timeout_ms
            } else {
                request.timeout_ms.min(remaining_ms)
            },
            ..Default::default()
        };
        let handshake_deadline = deadline
            .instant
            .min(tokio::time::Instant::now() + Duration::from_secs(10));
        check_original(&ledger)?;
        drop(ledger);
        let conn = tokio::time::timeout_at(handshake_deadline, async {
            if renewable {
                self.inner
                    .guest
                    .renewable_session(&live.vsock, greq, deadline.clone())
                    .await
            } else {
                self.inner
                    .guest
                    .scoped_session(&live.vsock, greq, deadline.clone())
                    .await
            }
        })
        .await
        .map_err(|_| MError::NotRunning("scoped command dispatch unresolved".into()))?
        .map_err(not_running_if_unreachable)?;
        let mut active_lease = None;
        let mut terminal_deadline = deadline.instant;
        if renewable {
            let mut ledger = journal.lock().await;
            self.scoped_journal(&ledger)?;
            check_original(&ledger)?;
            for (resource, e) in resources.iter().zip(&entries) {
                if self.scoped_target(e, ledger.instance())? != **resource {
                    return Err(MError::Conflict("execution target changed".into()));
                }
            }
            let evidence = ledger
                .acknowledge_active_operation(
                    &bundle.permit().admission,
                    execution_clock(clock_uncertainty_seconds)?,
                )
                .map_err(|_| invalid("active operation acknowledgement unresolved"))?;
            let sample = access::clock::ClockSample::read()
                .ok_or_else(|| invalid("qualified execution clock unavailable"))?;
            let lease = guestc::active_lease::ActiveLease::from_committed_bounded(
                evidence,
                &sample,
                deadline.instant,
                operation_deadline.ok_or_else(|| invalid("operation deadline missing"))?,
            )
            .map_err(not_running_if_unreachable)?;
            active_owner
                .as_ref()
                .ok_or_else(|| invalid("execution effect owner missing"))?
                .activate(lease.clone())
                .map_err(not_running_if_unreachable)?;
            terminal_deadline =
                tokio::time::Instant::now() + Duration::from_millis(request.timeout_ms + 10_000);
            active_lease = Some(lease);
        }
        drop(turns);
        if renewable {
            drop(control.as_mut().and_then(|c| c.guard.take()));
        }
        let mut conn = guestc::guarded_operations::GuardedConnection {
            conn,
            lease: active_lease.clone(),
        };
        let collect = async {
            let limits = &bundle.permit().limits;
            match limits.output_mode {
                Some(api::execution::OutputMode::CapturePerStreamV1) => {
                    guestc::collect_capture(&mut conn, limits.max_output_bytes).await
                }
                None => guestc::collect_limited(&mut conn, limits.max_output_bytes).await,
            }
        };
        let guarded = async {
            if let Some(lease) = &active_lease {
                lease.run(collect).await?
            } else {
                collect.await
            }
        };
        let out = tokio::time::timeout_at(terminal_deadline, guarded)
            .await
            .map_err(|_| {
                MError::NotRunning("execution deadline expired; outcome unresolved".into())
            })?
            .map_err(not_running_if_unreachable)?;
        drop(conn);
        let original = control.as_ref().and_then(|c| c.original.as_ref());
        let finish = async {
            let _admission = match (renewable, original) {
                (true, Some((admission, _, _))) => Some(admission.terminal_turn().await),
                _ => None,
            };
            let _turns = local_turns(&locks).await;
            let mut ledger = journal.lock().await;
            self.scoped_journal(&ledger)?;
            if !renewable {
                deadline.refresh().map_err(not_running_if_unreachable)?;
            }
            if let Some((admission, _, _)) = original {
                let sample = access::clock::ClockSample::read()
                    .ok_or_else(|| invalid("qualified execution clock unavailable"))?;
                active_owner
                    .as_ref()
                    .ok_or_else(|| invalid("execution effect owner missing"))?
                    .finish(admission, &mut ledger, &sample)
                    .map_err(|_| {
                        MError::Conflict("execution completion persistence unresolved".into())
                    })?;
            } else {
                if ledger.status(&bundle.permit().admission).ok().flatten()
                    != Some(Status::Consumed)
                {
                    return Err(invalid("execution admission changed"));
                }
                ledger
                    .finish(bundle.permit(), execution_clock(clock_uncertainty_seconds)?)
                    .map_err(|_| {
                        MError::Conflict("execution completion persistence unresolved".into())
                    })?;
            }
            Ok(())
        };
        tokio::time::timeout_at(terminal_deadline, finish)
            .await
            .map_err(|_| {
                MError::NotRunning(
                    "execution completion deadline elapsed; outcome unresolved".into(),
                )
            })??;
        drop(in_use);
        drop(active_owner);
        Ok(api::ExecResult {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            exit_code: out.code,
            timed_out: out.timed_out,
        })
    }
}
fn execution_clock(_uncertainty: u64) -> Result<access::Clock, MError> {
    access::clock::ClockSample::read()
        .and_then(|sample| sample.interval())
        .ok_or_else(|| invalid("qualified execution clock unavailable"))
}

// Never retain a subset while waiting for another resource's lifecycle turn.
pub(super) async fn local_turns(
    locks: &[Arc<tokio::sync::Mutex<()>>],
) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
    loop {
        let mut held = Vec::with_capacity(locks.len());
        let mut busy = None;
        for lock in locks {
            match lock.clone().try_lock_owned() {
                Ok(turn) => held.push(turn),
                Err(_) => {
                    busy = Some(lock.clone());
                    break;
                }
            }
        }
        let Some(busy) = busy else {
            return held;
        };
        drop(held);
        drop(busy.lock_owned().await);
        tokio::task::yield_now().await;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn scoped_resource_wait_never_retains_a_partial_set_of_lifecycle_locks() {
        let first = Arc::new(tokio::sync::Mutex::new(()));
        let second = Arc::new(tokio::sync::Mutex::new(()));
        let blocker = second.lock().await;
        let locks = [first.clone(), second.clone()];
        let turns = local_turns(&locks);
        tokio::pin!(turns);
        assert!(futures::poll!(&mut turns).is_pending());
        assert!(
            first.try_lock().is_ok(),
            "gateway/lifecycle lock must remain available while another resource is busy"
        );
        drop(blocker);
        let held = tokio::time::timeout(Duration::from_secs(1), turns)
            .await
            .unwrap();
        assert_eq!(held.len(), 2);
    }
}
