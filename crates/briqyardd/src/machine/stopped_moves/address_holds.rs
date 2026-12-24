use super::*;
use briqyard_api::move_reader::{FleetPhase, Format, MoveIdentity};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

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
            let valid_owner = moves.get(id).is_some_and(|m| {
                m.identity == hold.identity
                    && m.daemon == hold.daemon
                    && matches!(
                        (m.phase, hold.disposition),
                        (HostPhase::SourceRetired, FleetPhase::Published)
                            | (HostPhase::TargetAborted, FleetPhase::Aborted)
                    )
            });
            anyhow::ensure!(valid_owner, "address hold has no exact terminal move");
            let id = &hold.identity;
            anyhow::ensure!(
                hold.disposition != FleetPhase::Published
                    || (hold.subnet.is_some() && hold.never_reserved.is_empty()),
                "retired source address hold is incomplete"
            );
            view.namespaces
                .insert(id.namespace.clone(), hold.subnet.clone());
            if let Some(subnet) = &hold.subnet {
                anyhow::ensure!(
                    view.subnets.insert(subnet.index),
                    "duplicate stopped-move subnet hold"
                );
            }
            let mut endpoint_ids: HashSet<_> = id.endpoints.iter().map(String::as_str).collect();
            for endpoint in &hold.endpoints {
                let held = match &endpoint.delivery {
                    Delivery::Tcp(addr) => addr.port() != 0 && view.tcp.insert(addr.port()),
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
                view.endpoints.insert(
                    endpoint.id.clone(),
                    (id.machine.clone(), id.namespace.clone(), endpoint.clone()),
                );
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
                .context("namespace was not reserved for this stopped move")?;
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
