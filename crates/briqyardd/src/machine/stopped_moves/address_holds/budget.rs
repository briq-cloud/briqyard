use super::*;
use api::{StoppedMoveAddressHolds, StoppedMoveHoldBudget};

const MAX_HELD_PER_KIND: usize = 64;

fn pool_limit(size: usize) -> usize {
    (size / 10).min(MAX_HELD_PER_KIND)
}

impl MoveReaders {
    fn custody_without_address_manifest(&self) -> impl Iterator<Item = &MoveIdentity> {
        self.records
            .values()
            .filter(|record| {
                record.phase.holds_retirement_custody()
                    && !self
                        .address_holds
                        .records
                        .contains_key(&record.identity.machine)
            })
            .map(|record| &record.identity)
    }

    fn held_endpoints(
        &self,
        endpoints: &HashMap<String, EndpointRec>,
    ) -> Option<(HashSet<u16>, HashSet<String>)> {
        let mut tcp = self.address_holds.tcp.clone();
        let mut http = self.address_holds.http.clone();
        for identity in self.custody_without_address_manifest() {
            for id in &identity.endpoints {
                let row = raw_held_endpoint(identity, id, endpoints)?;
                match row.protocol.as_str() {
                    "tcp" if row.host.is_empty() => {
                        tcp.insert(row.host_port?);
                    }
                    "http" if row.host_port.is_none() => {
                        let label = crate::ingress::http_route_key(&row.host);
                        if label.len() > 253 || !label.split('.').all(api::valid_name) {
                            return None;
                        }
                        http.insert(label);
                    }
                    _ => return None,
                }
            }
        }
        Some((tcp, http))
    }

    fn held_subnets(&self, namespaces: &HashMap<String, Namespace>) -> Option<HashSet<u32>> {
        let mut subnets = self.address_holds.subnets.clone();
        for identity in self.custody_without_address_manifest() {
            subnets.insert(namespaces.get(&identity.namespace)?.rec.subnet_index);
        }
        Some(subnets)
    }
}

impl Manager {
    pub(in crate::machine::stopped_moves) fn check_projected_source_holds(
        &self,
        moves: &MoveReaders,
        identity: &MoveIdentity,
        endpoints: &HashMap<String, EndpointRec>,
    ) -> Result<(), MError> {
        let (mut tcp, mut http) = moves
            .held_endpoints(endpoints)
            .ok_or(MError::MoveUnresolved)?;
        for id in &identity.endpoints {
            let row = raw_held_endpoint(identity, id, endpoints).ok_or(MError::MoveUnresolved)?;
            match row.protocol.as_str() {
                "tcp" if row.host.is_empty() => {
                    tcp.insert(row.host_port.ok_or(MError::MoveUnresolved)?);
                }
                "http" if row.host_port.is_none() => {
                    let label = crate::ingress::http_route_key(&row.host);
                    if label.len() > 253 || !label.split('.').all(api::valid_name) {
                        return Err(MError::MoveUnresolved);
                    }
                    http.insert(label);
                }
                _ => return Err(MError::MoveUnresolved),
            }
        }
        let namespaces = self.inner.namespaces.lock().unwrap();
        let mut subnets = moves
            .held_subnets(&namespaces)
            .ok_or(MError::MoveUnresolved)?;
        let Some(namespace) = namespaces.get(&identity.namespace) else {
            return Err(MError::MoveUnresolved);
        };
        subnets.insert(namespace.rec.subnet_index);
        let (first, last) = endpoints::port_range(&self.inner.cfg.ingress.tcp_ports)?;
        if tcp.len() > pool_limit(usize::from(last) - usize::from(first) + 1)
            || http.len() > MAX_HELD_PER_KIND
            || subnets.len() > pool_limit(self.inner.range.count() as usize)
        {
            return Err(MError::Capacity(
                "stopped-move source address hold limit".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn stopped_move_address_holds_report(&self) -> Option<StoppedMoveAddressHolds> {
        let (first, last) = endpoints::port_range(&self.inner.cfg.ingress.tcp_ports).ok()?;
        let mut report = StoppedMoveAddressHolds {
            tcp_ports: StoppedMoveHoldBudget {
                held: None,
                limit: pool_limit(usize::from(last) - usize::from(first) + 1),
            },
            http_labels: StoppedMoveHoldBudget {
                held: None,
                limit: MAX_HELD_PER_KIND,
            },
            subnets: StoppedMoveHoldBudget {
                held: None,
                limit: pool_limit(self.inner.range.count() as usize),
            },
        };
        let Ok(_turn) = self.inner.namespace_lifecycle.try_read() else {
            return Some(report);
        };
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Some(report);
        }
        {
            let endpoints = self.inner.endpoints.lock().unwrap();
            let moves = self.inner.stopped_moves.lock().unwrap();
            (report.tcp_ports.held, report.http_labels.held) = moves
                .held_endpoints(&endpoints)
                .map(|(tcp, http)| (tcp.len(), http.len()))
                .unzip();
        }
        {
            let namespaces = self.inner.namespaces.lock().unwrap();
            let moves = self.inner.stopped_moves.lock().unwrap();
            report.subnets.held = moves.held_subnets(&namespaces).map(|subnets| subnets.len());
        }
        Some(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::harness_config;
    use serde_json::{json, Value};

    #[test]
    fn numeric_limit_is_rounded_down_and_capped() {
        for (size, limit) in [
            (9, 0),
            (10, 1),
            (19, 1),
            (20, 2),
            (639, 63),
            (640, 64),
            (2768, 64),
            (16384, 64),
        ] {
            assert_eq!(pool_limit(size), limit);
        }
    }

    fn report(m: &Manager) -> StoppedMoveAddressHolds {
        m.stopped_move_address_holds_report().unwrap()
    }

    fn held(report: StoppedMoveAddressHolds) -> (Option<usize>, Option<usize>, Option<usize>) {
        (
            report.tcp_ports.held,
            report.http_labels.held,
            report.subnets.held,
        )
    }

    fn source(n: u32, phase: HostPhase, ports: &[&str]) -> HostMove {
        HostMove {
            format: Format::V1,
            identity: MoveIdentity {
                operation: format!("mv_{n}"),
                machine: format!("m_{n}"),
                namespace: format!("old-{n}"),
                stopped_version: 1,
                source: "h_source".into(),
                target: "h_target".into(),
                endpoints: ports.iter().map(|id| (*id).into()).collect(),
            },
            daemon: "h_test".into(),
            phase,
            cleanup_parent_guid: None,
        }
    }

    fn save_source(m: &Manager, source: &HostMove) {
        m.inner
            .store
            .put_durable(RECORDS, &source.identity.machine, source)
            .unwrap();
        m.load_records(true).unwrap();
    }

    fn namespace(m: &Manager, source: &HostMove, index: u32, created_at: DateTime<Utc>) {
        m.inner
            .store
            .put_durable(
                crate::store::NAMESPACES,
                &source.identity.namespace,
                &NamespaceRec {
                    id: source.identity.namespace.clone(),
                    subnet_index: index,
                    created_at,
                    quota: api::Quota::default(),
                    quota_version: 1,
                },
            )
            .unwrap();
    }

    fn tcp(
        m: &Manager,
        source: &HostMove,
        id: &str,
        port: u16,
        created_at: DateTime<Utc>,
    ) -> Value {
        m.inner
            .store
            .put_durable(
                "endpoints",
                id,
                &EndpointRec {
                    id: id.into(),
                    machine_id: source.identity.machine.clone(),
                    namespace: source.identity.namespace.clone(),
                    port: 80,
                    protocol: "tcp".into(),
                    host_port: Some(port),
                    host: String::new(),
                    created_at,
                },
            )
            .unwrap();
        json!({
            "id": id, "created_at": created_at, "guest_port": 80,
            "delivery": {"tcp": format!("127.0.0.1:{port}")}
        })
    }

    #[tokio::test]
    async fn counts_raw_and_manifest_addresses_once_even_over_limit() {
        let h = harness_config(|cfg| {
            cfg.ingress.tcp_ports = "20000-20019".into();
            cfg.network.range = "10.64.0.0/20".into();
        })
        .await;
        let m = &h.m;
        m.inner.started.lock().unwrap().at = Utc::now();
        let created_at = Utc::now();
        let source_1 = source(1, HostPhase::SourceFenced, &["ep_a", "ep_b", "ep_http"]);
        let a = tcp(m, &source_1, "ep_a", 20000, created_at);
        let b = tcp(m, &source_1, "ep_b", 20001, created_at);
        let host = "old.example.test";
        m.inner
            .store
            .put_durable(
                "endpoints",
                "ep_http",
                &EndpointRec {
                    id: "ep_http".into(),
                    machine_id: source_1.identity.machine.clone(),
                    namespace: source_1.identity.namespace.clone(),
                    port: 80,
                    protocol: "http".into(),
                    host_port: None,
                    host: host.into(),
                    created_at,
                },
            )
            .unwrap();
        namespace(m, &source_1, 0, created_at);
        save_source(m, &source_1);
        let expected = json!({
            "tcp_ports": {"held": 2, "limit": 2},
            "http_labels": {"held": 1, "limit": 64},
            "subnets": {"held": 1, "limit": 1}
        });
        assert_eq!(serde_json::to_value(report(m)).unwrap(), expected);
        for disposition in ["published", "lost"] {
            m.inner.store.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, &source_1.identity.machine, &json!({
                "format": "v1",
                "identity": source_1.identity,
                "daemon": source_1.daemon,
                "disposition": disposition,
                "subnet": {"index": 0, "cidr": m.inner.range.subnet(0).unwrap().cidr(), "created_at": created_at},
                "endpoints": [a, b, {"id": "ep_http", "created_at": created_at,
                    "guest_port": 80, "delivery": {"http": host}}]
            })).unwrap();
            m.load_records(true).unwrap();
            assert_eq!(serde_json::to_value(report(m)).unwrap(), expected);
        }
        let source_2 = source(2, HostPhase::SourceHeld, &["ep_c"]);
        tcp(m, &source_2, "ep_c", 20002, created_at);
        namespace(m, &source_2, 1, created_at);
        save_source(m, &source_2);
        assert_eq!(held(report(m)), (Some(3), Some(1), Some(2)));
        h.ready().await;
        let ordinary = m.create_made(h.request("unmoved")).await.unwrap();
        let endpoint = m
            .create_endpoint(
                &ordinary.id,
                api::CreateEndpointRequest {
                    port: 80,
                    protocol: "tcp".into(),
                    host: String::new(),
                },
            )
            .unwrap();
        assert_eq!(endpoint.host_port, Some(20003));
        assert_eq!(held(report(m)), (Some(3), Some(1), Some(2)));
    }

    #[tokio::test]
    async fn reports_unknown_only_where_reservation_evidence_is_missing() {
        let h = harness_config(|cfg| {
            cfg.ingress.tcp_ports = "20000-20008".into();
            cfg.network.range = "10.64.0.0/22".into();
        })
        .await;
        let m = &h.m;
        assert_eq!(
            serde_json::to_value(report(m)).unwrap(),
            json!({
                "tcp_ports": {"held": null, "limit": 0},
                "http_labels": {"held": null, "limit": 64},
                "subnets": {"held": null, "limit": 0}
            })
        );
        m.inner.started.lock().unwrap().at = Utc::now();
        assert_eq!(held(report(m)), (Some(0), Some(0), Some(0)));
        let source = source(1, HostPhase::SourceRetired, &["ep_old"]);
        save_source(m, &source);
        assert_eq!(held(report(m)), (None, None, None));
        namespace(m, &source, 0, Utc::now());
        m.load_records(true).unwrap();
        assert_eq!(held(report(m)), (None, None, Some(1)));
        tcp(m, &source, "ep_old", 20000, Utc::now());
        m.load_records(true).unwrap();
        assert_eq!(held(report(m)), (Some(1), Some(0), Some(1)));
        {
            let mut endpoints = m.inner.endpoints.lock().unwrap();
            let old = endpoints.get_mut("ep_old").unwrap();
            old.protocol = "http".into();
            old.host = "old.example.test".into();
        }
        assert_eq!(held(report(m)), (None, None, Some(1)));
        let mut ordinary = source;
        for phase in [HostPhase::SourceAborted, HostPhase::TargetPublished] {
            ordinary.phase = phase;
            save_source(m, &ordinary);
            assert_eq!(held(report(m)), (Some(0), Some(0), Some(0)));
        }
        let transition = m.inner.namespace_lifecycle.write().await;
        assert_eq!(held(report(m)), (None, None, None));
        drop(transition);
        m.recovery_failed("fixture", anyhow!("unresolved recovery"));
        assert_eq!(held(report(m)), (None, None, None));
    }

    #[tokio::test]
    async fn recovery_reads_lifetime_records_beyond_the_inventory_entry_limit() {
        let h = harness_config(|cfg| cfg.ingress.tcp_ports = "20000-20019".into()).await;
        let m = &h.m;
        let held_source = source(0, HostPhase::SourceFenced, &["ep_held"]);
        let at = Utc::now();
        tcp(m, &held_source, "ep_held", 20000, at);
        namespace(m, &held_source, 0, at);
        m.inner
            .store
            .put_durable(RECORDS, &held_source.identity.machine, &held_source)
            .unwrap();
        for id in 1..=4096 {
            let recorded = source(id, HostPhase::SourceAborted, &[]);
            m.inner
                .store
                .put(RECORDS, &recorded.identity.machine, &recorded)
                .unwrap();
        }
        m.load_records(false).unwrap();
        m.inner.started.lock().unwrap().at = Utc::now();
        assert!(m.stopped_move_inventory().await.is_err());
        assert!(matches!(
            m.check_move_machine(&held_source.identity.machine),
            Err(MError::MoveUnresolved)
        ));
        assert_eq!(held(report(m)), (Some(1), Some(0), Some(1)));
        h.ready().await;
        let unrelated = m.create_made(h.request("unrelated")).await.unwrap();
        assert_ne!(unrelated.id, held_source.identity.machine);
        m.inner
            .store
            .put(RECORDS, "m_invalid", &"not a move record")
            .unwrap();
        assert!(m.load_records(false).is_err());
    }
}
