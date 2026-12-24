use super::*;
use briqyard_api::move_reader::{
    ConfirmPrivateSubnetAbort, ConfirmPrivateTcpAbort, ConfirmUnreservedAbort, FleetPhase, Format,
    MoveIdentity, MoveReservationInventory, PrivateSubnetAbortReceipt, PrivateTcpAbortReceipt,
    TcpDeliveryAcknowledgment, TcpDeliveryObserved, UnreservedAbortReceipt,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

mod private_subnet;
mod private_tcp;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddressHold {
    format: Format,
    identity: MoveIdentity,
    daemon: String,
    disposition: FleetPhase,
    subnet: Option<SubnetHold>,
    endpoints: Vec<EndpointHold>,
    #[serde(default)]
    never_reserved: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unreserved_abort_receipt: Option<UnreservedAbortReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp_publisher_policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp_delivery_acknowledgment: Option<TcpDeliveryAcknowledgment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_subnet_abort: Option<ConfirmPrivateSubnetAbort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_subnet_receipt: Option<PrivateSubnetAbortReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_tcp_abort: Option<ConfirmPrivateTcpAbort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_tcp_receipt: Option<PrivateTcpAbortReceipt>,
}

impl AddressHold {
    pub(super) fn reservations_sha256(&self) -> Result<String> {
        let manifest = serde_json::to_vec(&(
            self.format,
            &self.identity,
            &self.daemon,
            self.disposition,
            &self.subnet,
            &self.endpoints,
            &self.never_reserved,
            &self.tcp_publisher_policy_sha256,
        ))?;
        Ok(format!("{:x}", Sha256::digest(&manifest)))
    }

    pub(super) fn into_inventory(self) -> Result<MoveReservationInventory> {
        let reservations_sha256 = self.reservations_sha256()?;
        let mut tcp_endpoints = Vec::new();
        let mut http_endpoints = Vec::new();
        for endpoint in self.endpoints {
            match endpoint.delivery {
                Delivery::Tcp(_) => tcp_endpoints.push(endpoint.id),
                Delivery::Http(_) => http_endpoints.push(endpoint.id),
            }
        }
        Ok(MoveReservationInventory {
            disposition: self.disposition,
            reservations_sha256,
            subnet_reserved: self.subnet.is_some(),
            tcp_endpoints,
            http_endpoints,
            never_reserved: self.never_reserved,
            unreserved_abort: self.unreserved_abort_receipt,
            private_tcp_abort: self.private_tcp_receipt,
            private_subnet_abort: self.private_subnet_receipt,
        })
    }

    fn matches_tcp_acknowledgment(&self, ack: &TcpDeliveryAcknowledgment) -> Result<bool> {
        if !ack.valid()
            || self.disposition != FleetPhase::Published
            || ack.fleet.identity != self.identity
            || ack.daemon != self.daemon
            || self.tcp_publisher_policy_sha256.as_deref()
                != Some(ack.publisher_policy_sha256.as_str())
            || ack.reservations_sha256 != self.reservations_sha256()?
        {
            return Ok(false);
        }
        let mut old = HashSet::new();
        for endpoint in &self.endpoints {
            match endpoint.delivery {
                Delivery::Tcp(addr) => {
                    old.insert((addr.ip().to_canonical(), addr.port()));
                }
                Delivery::Http(_) => return Ok(false),
            }
        }
        Ok(ack
            .replacements
            .iter()
            .all(|r| !old.contains(&(r.address.ip().to_canonical(), r.address.port()))))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SubnetHold {
    index: u32,
    cidr: String,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EndpointHold {
    id: String,
    created_at: DateTime<Utc>,
    guest_port: std::num::NonZeroU16,
    delivery: Delivery,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Delivery {
    Tcp(SocketAddr),
    Http(String),
}

#[derive(Default)]
pub(super) struct AddressHolds {
    pub(super) records: BTreeMap<String, AddressHold>,
    endpoints: HashMap<String, (String, String, EndpointHold)>,
    never_reserved: HashSet<String>,
    released_endpoints: HashSet<String>,
    namespaces: HashMap<String, Option<SubnetHold>>,
    subnets: HashSet<u32>,
    tcp: HashSet<u16>,
    http: HashSet<String>,
}

impl AddressHolds {
    pub(super) fn load(
        records: BTreeMap<String, AddressHold>,
        moves: &BTreeMap<String, HostMove>,
    ) -> Result<Self> {
        let mut view = Self {
            records,
            ..Self::default()
        };
        for (id, hold) in &view.records {
            let host = moves
                .get(id)
                .filter(|m| {
                    m.identity == hold.identity
                        && m.daemon == hold.daemon
                        && matches!(
                            (m.phase, hold.disposition),
                            (HostPhase::SourceRetired, FleetPhase::Published)
                                | (HostPhase::TargetAborted, FleetPhase::Aborted)
                        )
                })
                .context("address hold has no exact terminal move")?;
            let id = &hold.identity;
            if let Some(receipt) = &hold.unreserved_abort_receipt {
                anyhow::ensure!(
                    receipt.valid()
                        && moves.get(&id.machine) == Some(&receipt.host)
                        && hold.subnet.is_none()
                        && hold.endpoints.is_empty(),
                    "unreserved abort receipt conflicts with stopped move"
                );
            }
            if let Some(ack) = &hold.tcp_delivery_acknowledgment {
                anyhow::ensure!(
                    hold.matches_tcp_acknowledgment(ack)?,
                    "TCP delivery acknowledgment conflicts with stopped-move reservations"
                );
            }
            hold.check_private_tcp_abort(host)?;
            hold.check_private_subnet_abort(host)?;
            anyhow::ensure!(
                hold.disposition != FleetPhase::Published
                    || (hold.subnet.is_some() && hold.never_reserved.is_empty()),
                "retired source address hold is incomplete"
            );
            let subnet = hold.held_subnet();
            view.namespaces
                .insert(id.namespace.clone(), subnet.cloned());
            if let Some(subnet) = subnet {
                anyhow::ensure!(
                    view.subnets.insert(subnet.index),
                    "duplicate stopped-move subnet hold"
                );
            }
            let mut endpoint_ids: HashSet<_> = id.endpoints.iter().map(String::as_str).collect();
            let mut local_tcp = HashSet::new();
            for endpoint in &hold.endpoints {
                let released = hold.released_private_tcp(&endpoint.id);
                let held = match &endpoint.delivery {
                    Delivery::Tcp(addr) => {
                        addr.port() != 0
                            && local_tcp.insert(addr.port())
                            && (released || view.tcp.insert(addr.port()))
                    }
                    Delivery::Http(name) => {
                        !name.is_empty()
                            && name.len() <= 253
                            && name.split('.').all(api::valid_name)
                            && view.http.insert(name.clone())
                    }
                };
                anyhow::ensure!(
                    held && endpoint_ids.remove(endpoint.id.as_str()),
                    "invalid or duplicate stopped-move endpoint hold"
                );
                if released {
                    view.released_endpoints.insert(endpoint.id.clone());
                } else {
                    view.endpoints.insert(
                        endpoint.id.clone(),
                        (id.machine.clone(), id.namespace.clone(), endpoint.clone()),
                    );
                }
            }
            for endpoint in &hold.never_reserved {
                anyhow::ensure!(
                    endpoint_ids.remove(endpoint.as_str()),
                    "invalid or duplicate unreserved move endpoint"
                );
                view.never_reserved.insert(endpoint.clone());
            }
            anyhow::ensure!(
                endpoint_ids.is_empty(),
                "stopped-move endpoint hold is incomplete"
            );
        }
        Ok(view)
    }

    pub(super) fn check_range(&self, range: &Range) -> Result<()> {
        for old in self.namespaces.values().flatten() {
            anyhow::ensure!(
                range.subnet(old.index)?.cidr() == old.cidr,
                "network range differs from a stopped-move subnet reservation"
            );
        }
        Ok(())
    }

    pub(super) fn check_endpoint(&self, e: &EndpointRec) -> Result<()> {
        anyhow::ensure!(
            !self.never_reserved.contains(&e.id),
            "endpoint was not reserved for this stopped move"
        );
        anyhow::ensure!(
            !self.released_endpoints.contains(&e.id),
            "released stopped-move endpoint has an ordinary record"
        );
        if let Some((machine, namespace, old)) = self.endpoints.get(&e.id) {
            let same_delivery = match &old.delivery {
                Delivery::Tcp(addr) => {
                    e.protocol == "tcp" && e.host_port == Some(addr.port()) && e.host.is_empty()
                }
                Delivery::Http(name) => {
                    e.protocol == "http" && e.host_port.is_none() && e.host == *name
                }
            };
            anyhow::ensure!(
                e.machine_id == *machine
                    && e.namespace == *namespace
                    && e.created_at == old.created_at
                    && e.port == old.guest_port.get()
                    && same_delivery,
                "endpoint does not match its stopped-move reservation"
            );
        } else {
            anyhow::ensure!(
                !e.host_port.is_some_and(|port| self.tcp.contains(&port))
                    && !self.has_http_label(&e.host),
                "endpoint shares a stopped-move reservation"
            );
        }
        Ok(())
    }

    pub(super) fn check_namespace(&self, rec: &NamespaceRec) -> Result<()> {
        if let Some(old) = self.namespaces.get(&rec.id) {
            let old = old
                .as_ref()
                .context("namespace has no usable stopped-move reservation")?;
            anyhow::ensure!(
                rec.subnet_index == old.index && rec.created_at == old.created_at,
                "namespace does not match its stopped-move reservation"
            );
        } else {
            anyhow::ensure!(
                !self.subnets.contains(&rec.subnet_index),
                "namespace shares a stopped-move reservation"
            );
        }
        Ok(())
    }

    pub(super) fn has_cleared_backing(&self, machine: &str) -> bool {
        self.records.get(machine).is_some_and(|hold| {
            hold.unreserved_abort_receipt.is_some() || hold.private_subnet_receipt.is_some()
        })
    }

    pub(super) fn has_private_release_receipts(&self) -> bool {
        self.records
            .values()
            .any(|hold| hold.private_subnet_receipt.is_some() || hold.private_tcp_receipt.is_some())
    }

    pub(super) fn tcp_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.tcp.iter().copied()
    }

    pub(super) fn has_http_label(&self, host: &str) -> bool {
        self.http.contains(&host.to_ascii_lowercase())
    }

    pub(super) fn subnet_indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.subnets.iter().copied()
    }
}

impl Manager {
    pub async fn acknowledge_stopped_move_tcp_delivery(
        &self,
        acknowledgment: TcpDeliveryAcknowledgment,
    ) -> Result<TcpDeliveryObserved, MError> {
        if !acknowledgment.valid() || acknowledgment.daemon != self.inner.host_id {
            return Err(invalid("invalid stopped-move TCP delivery acknowledgment"));
        }
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Err(MError::MoveUnresolved);
        }
        let _transition = self.inner.namespace_lifecycle.write().await;
        let store = &self.inner.store;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        let identity = &acknowledgment.fleet.identity;
        let hold = moves
            .address_holds
            .records
            .get_mut(&identity.machine)
            .ok_or(MError::MoveUnresolved)?;
        if !hold.matches_tcp_acknowledgment(&acknowledgment)?
            || hold
                .tcp_delivery_acknowledgment
                .as_ref()
                .is_some_and(|prior| prior != &acknowledgment)
        {
            return Err(MError::MoveUnresolved);
        }
        if hold.tcp_delivery_acknowledgment.is_none() {
            store.sync_dir(RECORDS)?;
            hold.tcp_delivery_acknowledgment = Some(acknowledgment.clone());
            store.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, &identity.machine, hold)?;
        } else {
            store.sync_dir(STOPPED_MOVE_ADDRESS_HOLDS)?;
        }
        let observed_for_ms = self
            .inner
            .stopped_move_delivery_observed
            .lock()
            .unwrap()
            .entry(identity.operation.clone())
            .or_insert_with(tokio::time::Instant::now)
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        Ok(TcpDeliveryObserved {
            acknowledgment,
            observed_for_ms,
        })
    }

    pub async fn confirm_unreserved_abort(
        &self,
        claim: ConfirmUnreservedAbort,
    ) -> Result<UnreservedAbortReceipt, MError> {
        if claim.daemon != self.inner.host_id
            || claim.fleet.phase != FleetPhase::Aborted
            || !claim.fleet.identity.valid()
        {
            return Err(invalid("invalid stopped-move unreserved abort claim"));
        }
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Err(MError::MoveUnresolved);
        }
        let _transition = self.inner.namespace_lifecycle.write().await;
        let store = &self.inner.store;
        let mut moves = MoveReaders::load(store, &self.inner.host_id)?;
        let id = &claim.fleet.identity;
        let host = moves
            .records
            .get(&id.machine)
            .filter(|r| r.phase == HostPhase::TargetAborted && r.identity == *id)
            .ok_or(MError::MoveUnresolved)?;
        let hold = moves
            .address_holds
            .records
            .get_mut(&id.machine)
            .filter(|h| h.subnet.is_none() && h.endpoints.is_empty())
            .ok_or(MError::MoveUnresolved)?;
        if let Some(receipt) = &hold.unreserved_abort_receipt {
            if receipt.claim != claim {
                return Err(MError::MoveUnresolved);
            }
            store.sync_dir(STOPPED_MOVE_ADDRESS_HOLDS)?;
            return Ok(receipt.clone());
        }
        let reserved = self.namespace_of(&id.namespace).is_some()
            || self.assignment_namespace_held(&id.namespace)
            || self
                .inner
                .namespace_reserved
                .lock()
                .unwrap()
                .contains_key(&id.namespace)
            || self
                .inner
                .launch_holds
                .lock()
                .unwrap()
                .values()
                .any(|r| r.namespace == id.namespace);
        if reserved
            || store
                .get::<NamespaceRec>(crate::store::NAMESPACES, &id.namespace)?
                .is_some()
            || store
                .list::<Record>("machines")?
                .iter()
                .any(|r| r.id == id.machine || r.namespace == id.namespace)
            || store
                .list::<EndpointRec>("endpoints")?
                .iter()
                .any(|e| e.namespace == id.namespace || id.endpoints.contains(&e.id))
            || self.inner.zfs.exists(&format!("m/{}", id.machine)).await?
            || self
                .inner
                .zfs
                .exists(&format!("moves/target/{}", id.operation))
                .await?
        {
            return Err(MError::MoveUnresolved);
        }
        store.sync_dir(RECORDS)?;
        store.sync_dir(crate::store::NAMESPACES)?;
        store.sync_dir("machines")?;
        store.sync_dir("endpoints")?;
        let receipt = UnreservedAbortReceipt {
            host: host.clone(),
            claim,
        };
        hold.unreserved_abort_receipt = Some(receipt.clone());
        store.put_durable(
            STOPPED_MOVE_ADDRESS_HOLDS,
            &receipt.host.identity.machine,
            hold,
        )?;
        Ok(receipt)
    }
}
