use super::*;
use crate::{
    backup::checkpoint::CheckpointPhase, enrollment::Enrollment, registry::HostRec, AppState,
};
use briqyard_api::move_reader::{FleetMove, HostMove, HostPhase};
use briqyard_api::move_writer::{Intent, Participant};

const RPC_BOUND: std::time::Duration = std::time::Duration::from_secs(10);
const STORE_BOUND: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_CLAIM: usize = 65536;

pub(super) mod start;

impl AppState {
    pub(crate) async fn prepare_stopped_move_intent(&self, intent: &Intent) -> Result<()> {
        anyhow::ensure!(intent.valid(), "invalid stopped-move intent");
        let epoch = self
            .cfg
            .stopped_move_floor_epoch
            .as_deref()
            .filter(|epoch| *epoch == intent.epoch)
            .context("stopped-move floor is not configured for this intent")?;
        let dir = self.state_path.parent().context("registry has no parent")?;
        anyhow::ensure!(
            verify_local(dir, Some(epoch))?,
            "stopped-move floor is not armed"
        );
        let backup = self
            .backup
            .as_ref()
            .context("stopped moves require registry backup")?;
        let store = backup.floor_store();
        let _turn = self.peer_loss_turn.lock().await;
        let (mut archive, hosts, replay) = {
            let reg = self.reg.lock().unwrap();
            (
                reg.clone(),
                participants(&reg, intent)?,
                preparing(&reg, intent)?,
            )
        };
        let evidence = verify(Some(epoch), Some(store), &archive).await?;
        backup
            .verify_stopped_move_checkpoint_predecessors(
                epoch,
                &intent.identity.operation,
                &evidence.writer_anchors,
            )
            .await?;
        observe(self, &hosts, intent).await?;
        let anchor = intent_anchor(intent)?;
        let claim = serde_json::to_vec(intent)?;
        let binding = format!(
            "fleet/stopped-move-writer-claims/{epoch}/{}.json",
            intent.identity.machine
        );
        let path = key(&prefix(epoch), &intent.identity.operation, Fact::Intent);
        tokio::time::timeout(STORE_BOUND, async {
            if replay || !self.cfg.stopped_move_writer {
                anyhow::ensure!(
                    store.get_small_bytes(&binding, MAX_CLAIM).await? == claim,
                    "registered stopped move has no exact original claim"
                );
            } else {
                store.create_verified_bytes(&binding, &claim).await?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("stopped-move claim write timed out")??;
        install_preparing(&mut archive, intent)?;
        backup
            .stopped_move_checkpoint(
                epoch,
                &intent.identity.operation,
                CheckpointPhase::Intent,
                &digest(&anchor)?,
                &archive,
            )
            .await?;
        {
            let mut reg = self.reg.lock().unwrap();
            recheck(&reg, &hosts, intent)?;
            install_preparing(&mut reg, intent)?;
        }
        self.save().await?;
        let bytes = serde_json::to_vec(&anchor)?;
        tokio::time::timeout(STORE_BOUND, store.create_verified_bytes(&path, &bytes))
            .await
            .context("stopped-move external intent write timed out")??;
        observe(self, &hosts, intent).await?;
        let reg = self.reg.lock().unwrap();
        recheck(&reg, &hosts, intent)?;
        anyhow::ensure!(
            preparing(&reg, intent)?,
            "stopped-move intent changed after publication"
        );
        Ok(())
    }

    pub(crate) async fn route_stopped_move(
        &self,
        intent: &Intent,
        source: &HostMove,
    ) -> Result<FleetMove> {
        anyhow::ensure!(
            source.identity == intent.identity
                && source.daemon == intent.source.daemon
                && source.phase == HostPhase::SourceFenced
                && source.cleanup_parent_guid.is_none(),
            "stopped-move source did not confirm withdrawal"
        );
        let _turn = self.peer_loss_turn.lock().await;
        self.verify_stopped_move_claim(intent).await?;
        let id = &intent.identity;
        let route = {
            let mut reg = self.reg.lock().unwrap();
            participants(&reg, intent)?;
            let entry = reg
                .fenced_moves
                .get_mut(&id.machine)
                .context("stopped move is absent")?;
            anyhow::ensure!(
                entry.identity == *id
                    && matches!(entry.phase, FleetPhase::Preparing | FleetPhase::Routed),
                "stopped move cannot route from this phase"
            );
            entry.phase = FleetPhase::Routed;
            let route = entry.clone();
            move_indexes(&mut reg, id, &id.target);
            route
        };
        self.save().await?;
        Ok(route)
    }

    pub(crate) async fn settle_stopped_move(
        &self,
        intent: &Intent,
        source: HostMove,
        target: HostMove,
    ) -> Result<FleetMove> {
        let _turn = self.peer_loss_turn.lock().await;
        self.verify_stopped_move_claim(intent).await?;
        let backup = self
            .backup
            .as_ref()
            .context("stopped moves require registry backup")?;
        let store = backup.floor_store();
        let id = &intent.identity;
        let decision = NormalDecision::from_move_writer(intent, source, target)?;
        let anchor = decision.anchor(&intent.epoch, id)?;
        let outcome = decision.outcome()?;
        let mut archive = {
            let reg = self.reg.lock().unwrap();
            participants(&reg, intent)?;
            let entry = reg
                .fenced_moves
                .get(&id.machine)
                .context("stopped move is absent")?;
            decision.verify_entry(entry)?;
            anyhow::ensure!(
                entry.phase != FleetPhase::Lost,
                "lost stopped move cannot settle normally"
            );
            if let Some(current) = reg.stopped_move_decisions.get(&id.machine) {
                anyhow::ensure!(current.matches(&anchor)?, "stopped-move receipts changed");
            }
            reg.clone()
        };
        let evidence = verify(Some(&intent.epoch), Some(store), &archive).await?;
        backup
            .verify_stopped_move_checkpoint_predecessors(
                &intent.epoch,
                &id.operation,
                &evidence.writer_anchors,
            )
            .await?;
        archive
            .stopped_move_decisions
            .insert(id.machine.clone(), decision.clone());
        backup
            .stopped_move_checkpoint(
                &intent.epoch,
                &id.operation,
                CheckpointPhase::Decision,
                &digest(&anchor)?,
                &archive,
            )
            .await?;
        {
            let mut reg = self.reg.lock().unwrap();
            participants(&reg, intent)?;
            let entry = reg
                .fenced_moves
                .get(&id.machine)
                .context("stopped move is absent")?;
            decision.verify_entry(entry)?;
            if let Some(existing) = reg.stopped_move_decisions.get(&id.machine) {
                anyhow::ensure!(existing.matches(&anchor)?, "stopped-move receipts changed");
                if existing.verified() && entry.phase == outcome {
                    return Ok(entry.clone());
                }
            } else {
                reg.stopped_move_decisions
                    .insert(id.machine.clone(), decision);
            }
        }
        self.save().await?;
        let bytes = serde_json::to_vec(&anchor)?;
        let path = key(&prefix(&intent.epoch), &id.operation, anchor.fact);
        tokio::time::timeout(STORE_BOUND, store.create_verified_bytes(&path, &bytes))
            .await
            .context("stopped-move external decision write timed out")??;
        let owner = outcome
            .owner(id)
            .context("normal stopped move has no owner")?;
        let terminal = {
            let mut reg = self.reg.lock().unwrap();
            participants(&reg, intent)?;
            let decision = reg
                .stopped_move_decisions
                .get_mut(&id.machine)
                .context("stopped-move decision is absent")?;
            anyhow::ensure!(decision.matches(&anchor)?, "stopped-move receipts changed");
            decision.set_unverified();
            let entry = reg
                .fenced_moves
                .get_mut(&id.machine)
                .context("stopped move is absent")?;
            anyhow::ensure!(
                entry.identity == *id && entry.phase != FleetPhase::Lost,
                "stopped move cannot publish"
            );
            entry.phase = outcome;
            let terminal = entry.clone();
            move_indexes(&mut reg, id, owner);
            terminal
        };
        self.save().await?;
        {
            let mut reg = self.reg.lock().unwrap();
            participants(&reg, intent)?;
            anyhow::ensure!(
                reg.fenced_moves.get(&id.machine) == Some(&terminal),
                "stopped move changed after normalization"
            );
            let decision = reg
                .stopped_move_decisions
                .get_mut(&id.machine)
                .context("stopped-move decision is absent")?;
            anyhow::ensure!(decision.matches(&anchor)?, "stopped-move receipts changed");
            decision.set_verified();
        }
        Ok(terminal)
    }

    async fn verify_stopped_move_claim(&self, intent: &Intent) -> Result<()> {
        anyhow::ensure!(
            intent.valid()
                && self.cfg.stopped_move_floor_epoch.as_deref() == Some(intent.epoch.as_str()),
            "stopped move is not on the configured floor"
        );
        let store = self
            .backup
            .as_ref()
            .context("stopped moves require registry backup")?
            .floor_store();
        let binding = format!(
            "fleet/stopped-move-writer-claims/{}/{}.json",
            intent.epoch, intent.identity.machine
        );
        let path = key(
            &prefix(&intent.epoch),
            &intent.identity.operation,
            Fact::Intent,
        );
        let claim = serde_json::to_vec(intent)?;
        let anchor = serde_json::to_vec(&intent_anchor(intent)?)?;
        tokio::time::timeout(STORE_BOUND, async {
            anyhow::ensure!(
                store.get_small_bytes(&binding, MAX_CLAIM).await? == claim
                    && store.get_small_bytes(&path, MAX_CLAIM).await? == anchor,
                "stopped move has no exact original claim and intent anchor"
            );
            Ok(())
        })
        .await
        .context("stopped-move claim readback timed out")?
    }
}

fn move_indexes(reg: &mut Registry, id: &MoveIdentity, owner: &str) {
    reg.machines.insert(id.machine.clone(), owner.to_owned());
    for endpoint in &id.endpoints {
        reg.endpoints.insert(endpoint.clone(), owner.to_owned());
    }
    if reg
        .namespaces
        .get(&id.namespace)
        .is_none_or(|current| current != owner)
    {
        reg.namespaces
            .insert(id.namespace.clone(), owner.to_owned());
        reg.note_namespace_create(&id.namespace);
    }
}

fn intent_anchor(intent: &Intent) -> Result<Anchor> {
    Ok(Anchor {
        format: Format::V1,
        epoch: intent.epoch.clone(),
        operation: intent.identity.operation.clone(),
        identity_digest: identity_digest(&intent.identity)?,
        fact: Fact::Intent,
        registration_digest: Some(digest(&(
            (&intent.source.registration, &intent.source.daemon),
            (&intent.target.registration, &intent.target.daemon),
        ))?),
        decision_digest: None,
    })
}

fn member(reg: &Registry, id: &str, want: &Participant) -> Result<HostRec> {
    let host = reg
        .hosts
        .get(id)
        .context("stopped-move participant absent")?;
    let url = reqwest::Url::parse(&host.url).context("invalid stopped-move participant URL")?;
    anyhow::ensure!(
        host.id == id
            && host.url == want.url
            && url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && !host.token.is_empty()
            && host.state == "ready"
            && !reg.peer_loss_pending(id)
            && briqyard_api::tls::parse_fingerprint(&host.tls_fingerprint).is_ok_and(|pin| {
                want.registration
                    .matches(&pin, host.enrollment.as_ref().map(Enrollment::id))
            }),
        "stopped-move participant registration changed"
    );
    Ok(host.clone())
}

fn participants(reg: &Registry, intent: &Intent) -> Result<[HostRec; 2]> {
    let source = member(reg, &intent.identity.source, &intent.source)?;
    let target = member(reg, &intent.identity.target, &intent.target)?;
    anyhow::ensure!(
        !source.region.is_empty() && source.region == target.region && source.url != target.url,
        "stopped move requires distinct participants in one region"
    );
    Ok([source, target])
}

fn recheck(reg: &Registry, old: &[HostRec; 2], intent: &Intent) -> Result<()> {
    let hosts = participants(reg, intent)?;
    anyhow::ensure!(
        hosts
            .iter()
            .zip(old)
            .all(|(now, then)| now.token == then.token && now.region == then.region),
        "stopped-move participant changed during preparation"
    );
    Ok(())
}

async fn observe(st: &AppState, hosts: &[HostRec; 2], intent: &Intent) -> Result<()> {
    for (host, member) in hosts.iter().zip([&intent.source, &intent.target]) {
        let response = start::request(
            st,
            host,
            reqwest::Method::GET,
            "/v1/status",
            crate::Link::Control,
        )?
        .timeout(RPC_BOUND)
        .send()
        .await?;
        anyhow::ensure!(
            response.status().is_success(),
            "stopped-move participant unavailable"
        );
        let status = response.json::<serde_json::Value>().await?;
        anyhow::ensure!(
            status["host_id"].as_str() == Some(member.daemon.as_str())
                && status["stopped_move_reader_v1"] == true,
            "stopped-move participant did not confirm its identity and reader"
        );
    }
    Ok(())
}

fn preparing(reg: &Registry, intent: &Intent) -> Result<bool> {
    let id = &intent.identity;
    for other in reg.fenced_moves.iter() {
        if other.identity.machine == id.machine {
            anyhow::ensure!(
                other.identity == *id
                    && other.phase == FleetPhase::Preparing
                    && !reg.stopped_move_decisions.contains_key(&id.machine),
                "stopped move is no longer at its exact preparation"
            );
            return Ok(true);
        }
        anyhow::ensure!(
            other.identity.namespace != id.namespace
                && other.identity.operation != id.operation
                && !other
                    .identity
                    .endpoints
                    .iter()
                    .any(|endpoint| id.endpoints.contains(endpoint)),
            "conflicting stopped move already owns this identity"
        );
    }
    anyhow::ensure!(
        !reg.fenced_moves.iter().any(|other| {
            matches!(other.phase, FleetPhase::Preparing | FleetPhase::Routed)
                || reg
                    .stopped_move_decisions
                    .get(&other.identity.machine)
                    .is_some_and(|decision| !decision.verified())
        }),
        "another stopped move must finish before a new one can begin"
    );
    anyhow::ensure!(
        reg.namespaces.get(&id.namespace) == Some(&id.source)
            && reg.machines.get(&id.machine) == Some(&id.source)
            && id
                .endpoints
                .iter()
                .all(|endpoint| reg.endpoints.get(endpoint) == Some(&id.source)),
        "stopped-move source no longer owns the machine and endpoints"
    );
    Ok(false)
}

fn install_preparing(reg: &mut Registry, intent: &Intent) -> Result<()> {
    if !preparing(reg, intent)? {
        reg.fenced_moves.insert(
            intent.identity.machine.clone(),
            FleetMove {
                format: Format::V1,
                identity: intent.identity.clone(),
                phase: FleetPhase::Preparing,
            },
        )?;
    }
    Ok(())
}
