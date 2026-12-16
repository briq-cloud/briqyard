//! A disk fork of a machine bound to a gateway loaded policy, into a namespace of its own whose
//! gateway carries the same rules (ADR 0176). Admitted on a proof the daemon checks by
//! rebuilding both commitments; eligibility afterwards reads only the child's own record.

use super::*;
use sha2::{Digest, Sha256};

/// What a policy fork keeps of its making, from its first `creating` record on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyForkOrigin {
    pub proof: api::PolicyForkProof,
    pub source_machine: String,
    /// The source's binding when the fork was admitted.
    pub source_policy: api::GatewayPolicyBinding,
}

/// The binding a gateway born with `proof`'s rules and `who`'s identity reports.
pub(super) fn commitment(
    proof: &api::PolicyForkProof,
    who: &api::PolicyIdentity,
) -> api::GatewayPolicyBinding {
    api::GatewayPolicyBinding {
        policy_format: proof.policy_format,
        policy_digest: format!(
            "sha256:{}",
            hex::encode(Sha256::digest(proof.canonical(who)))
        ),
        enforcement_version: api::GATEWAY_POLICY_ENFORCEMENT,
    }
}

fn mismatch(why: &str) -> MError {
    MError::PolicyFork(format!("policy fork refused: {why}"))
}

/// The proof's own rules between its two identities.
fn pair(proof: &api::PolicyForkProof) -> Result<(), &'static str> {
    if proof.source.namespace == proof.target.namespace {
        return Err("the target namespace is the source's");
    }
    if proof.source.team_id != proof.target.team_id {
        return Err("source and target belong to different teams");
    }
    if proof.source.briq_id == proof.target.briq_id {
        return Err("source and target have the same briq id");
    }
    Ok(())
}

impl PolicyForkOrigin {
    /// The proof against the record that carries it.
    fn verifies(&self, rec: &Record) -> bool {
        self.proof.check().is_ok()
            && pair(&self.proof).is_ok()
            && api::valid_id(&self.source_machine)
            && self.proof.target.namespace == rec.namespace
            && commitment(&self.proof, &self.proof.source) == self.source_policy
            && rec.egress.gateway_policy.as_ref()
                == Some(&commitment(&self.proof, &self.proof.target))
    }
}

impl Record {
    /// Whether a gateway loaded policy may serve this machine: a record with the policy-fork
    /// marker by the fork rule alone, whatever else it says; any other by the cold-born rule.
    pub(super) fn policy_admissible(&self) -> bool {
        match &self.policy_fork {
            Some(origin) => self.valid_policy_fork(origin),
            None => self.is_cold_born(),
        }
    }

    /// A policy fork whose create failed before its copy and whose destroy was cut short: its
    /// provenance holds and no disk of the source's was copied. Recovery lets its destroy
    /// finish; it is never admissible, so nothing starts, forks or serves it.
    pub(super) fn policy_fork_teardown(&self) -> bool {
        self.state == state::DESTROYING
            && self.fork.is_none()
            && self
                .policy_fork
                .as_ref()
                .is_some_and(|origin| self.policy_fork_provenance(origin))
    }

    fn valid_policy_fork(&self, origin: &PolicyForkOrigin) -> bool {
        self.policy_fork_provenance(origin)
            // The copy fills `fork`; a record with disks has had its copy.
            && match &self.fork {
                Some(fork) => fork.machine_id == origin.source_machine,
                None => !self.has_disks(),
            }
    }

    fn policy_fork_provenance(&self, origin: &PolicyForkOrigin) -> bool {
        self.from_source
            && origin.verifies(self)
            && self.egress.mode == api::egress::VIA
            && self.egress.via_gateway()
            && !self.egress.siblings
            && !self.is_gateway()
            && self.template_birth.is_none()
            && self.clone_origin.is_none()
            && self.warm_slot.is_none()
            && self.launch_identity.is_none()
            && self.assigned_run.is_none()
            && self.volume_from.is_none()
    }
}

impl Manager {
    pub(crate) fn policy_fork_v1(&self) -> bool {
        self.inner.cfg.network.policy_forks
    }

    /// The raw request, before any replay, lock or claim: a plain disk fork routed through its
    /// namespace's gateway with a binding, on a host that admits policy forks.
    pub(super) fn check_policy_fork_request(
        &self,
        req: &api::CreateMachineRequest,
        internal: bool,
    ) -> Result<(), MError> {
        let Some(fork) = &req.fork else {
            return Ok(());
        };
        let Some(proof) = &fork.policy_proof else {
            return Ok(());
        };
        if !self.policy_fork_v1() {
            return Err(MError::Unsupported(
                "this host does not admit policy forks (network.policy_forks)".into(),
            ));
        }
        proof.check().map_err(invalid)?;
        if internal
            || !(fork.copy.is_empty() || fork.copy == "disk")
            || fork.snapshot.is_some()
            || req.restore.is_some()
            || req.sandbox_seed.is_some()
            || req.template_build.is_some()
            || req.clone_hooks.is_some()
            || req.gateway_policy.is_some()
            || req.volume.as_ref().is_some_and(|v| v.from.is_some())
        {
            return Err(invalid(
                "a policy fork is a plain disk fork: no snapshot, restore, seed, template build, clone hooks or lineage volume",
            ));
        }
        match &req.egress {
            Some(e)
                if e.mode == api::egress::VIA
                    && e.via_gateway()
                    && !e.siblings
                    && e.gateway_policy.is_some() =>
            {
                Ok(())
            }
            _ => Err(invalid(
                "a policy fork routes via its namespace's gateway, with the target's binding and no siblings",
            )),
        }
    }

    /// The proof against the source and the child's record: both commitments rebuilt, never
    /// taken from the caller. What the child keeps.
    pub(super) fn admit_policy_fork(
        &self,
        proof: &api::PolicyForkProof,
        source: &Record,
        rec: &Record,
    ) -> Result<PolicyForkOrigin, MError> {
        let source_policy = source
            .egress
            .gateway_policy
            .clone()
            .ok_or_else(|| mismatch("the source carries no gateway loaded policy"))?;
        if source.is_gateway() || source.volume_from.is_some() || !source.policy_admissible() {
            return Err(mismatch(
                "the source is neither a machine created fresh nor a policy fork",
            ));
        }
        if proof.source.namespace != source.namespace {
            return Err(mismatch("source.namespace is not the source's namespace"));
        }
        if proof.target.namespace != rec.namespace {
            return Err(mismatch("target.namespace is not the request's namespace"));
        }
        pair(proof).map_err(mismatch)?;
        if commitment(proof, &proof.source) != source_policy {
            return Err(mismatch("the proof does not rebuild the source's binding"));
        }
        if rec.egress.gateway_policy.as_ref() != Some(&commitment(proof, &proof.target)) {
            return Err(mismatch("the proof does not rebuild the request's binding"));
        }
        Ok(PolicyForkOrigin {
            proof: proof.clone(),
            source_machine: source.id.clone(),
            source_policy,
        })
    }

    /// `name_taken` for a create request.
    pub(super) fn name_taken_by(
        &self,
        existing: &Arc<Entry>,
        req: &api::CreateMachineRequest,
    ) -> MError {
        let asked = req.fork.as_ref().and_then(|f| {
            f.policy_proof
                .as_deref()
                .map(|p| (p, f.machine_id.as_str(), req.egress.as_ref()))
        });
        self.name_taken(existing, asked)
    }

    /// A disk fork's source: with a proof, the provenance the child keeps; without one, a
    /// source bound to a loaded policy is refused (ADR 0143).
    pub(super) fn fork_source_policy(
        &self,
        fork: &api::ForkSpec,
        source: &Record,
        rec: &Record,
    ) -> Result<Option<Box<PolicyForkOrigin>>, MError> {
        match &fork.policy_proof {
            Some(proof) => Ok(Some(Box::new(self.admit_policy_fork(proof, source, rec)?))),
            None => self.check_policy_source(source).map(|()| None),
        }
    }

    /// A policy fork starts only while its own record proves it.
    pub(super) fn check_policy_fork_start(rec: &Record) -> Result<(), MError> {
        match rec.policy_fork.is_some() && !rec.policy_admissible() {
            true => Err(MError::PolicyFork(
                "policy fork refused: its record no longer proves its policy".into(),
            )),
            false => Ok(()),
        }
    }

    /// A machine of that name exists. Asked for a policy fork (its proof, source and egress),
    /// the same policy fork is answered with it and anything else is a conflict: a name alone
    /// never makes another machine the child.
    pub(super) fn name_taken(
        &self,
        existing: &Arc<Entry>,
        asked: Option<(&api::PolicyForkProof, &str, Option<&api::Egress>)>,
    ) -> MError {
        if let Some((proof, source, egress)) = asked {
            let r = existing.snapshot();
            let same = r
                .policy_fork
                .as_ref()
                .is_some_and(|o| o.proof == *proof && o.source_machine == source)
                && Some(&r.egress) == egress
                && r.policy_admissible();
            if !same {
                return MError::Conflict(format!(
                    "machine {} has that name in the namespace and is not this policy fork",
                    r.id
                ));
            }
        }
        MError::NameTaken(Box::new(self.view(existing)))
    }

    /// A policy fork's namespace holds it and its gateway only: `incoming` joins its namespace
    /// only when that stays true, counting retained assignment targets. The caller holds the
    /// machine map.
    pub(super) fn check_fork_namespace(
        &self,
        machines: &HashMap<String, Arc<Entry>>,
        incoming: &Record,
    ) -> Result<(), MError> {
        if incoming.is_gateway() {
            return Ok(());
        }
        let peers = machines
            .values()
            .map(|e| e.snapshot())
            .chain(self.assignment_targets())
            .filter(|r| {
                r.namespace == incoming.namespace && r.id != incoming.id && !r.is_gateway()
            });
        for peer in peers {
            if incoming.policy_fork.is_some() {
                return Err(MError::Conflict(format!(
                    "a policy fork's namespace holds only it and its gateway: {} is in {}",
                    peer.id, incoming.namespace
                )));
            }
            if peer.policy_fork.is_some() {
                return Err(MError::Conflict(format!(
                    "namespace {} holds policy fork {}: no other machine joins it",
                    incoming.namespace, peer.id
                )));
            }
        }
        Ok(())
    }

    /// Under the source's clone lock, before its copy: the source is still the one the proof
    /// was checked against.
    pub(super) fn recheck_policy_fork_source(
        origin: &PolicyForkOrigin,
        source: &Record,
    ) -> Result<()> {
        anyhow::ensure!(
            source.id == origin.source_machine
                && source.namespace == origin.proof.source.namespace
                && source.egress.gateway_policy.as_ref() == Some(&origin.source_policy)
                && source.policy_admissible(),
            "policy fork source {} changed before its copy",
            source.id
        );
        Ok(())
    }
}
