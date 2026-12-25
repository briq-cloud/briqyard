use super::*;
use crate::ingress::Ingress;

impl AddressHold {
    pub(super) fn released_private_tcp(&self, endpoint: &str) -> bool {
        self.private_tcp_receipt.as_ref().is_some_and(|receipt| {
            receipt
                .claim
                .endpoints
                .binary_search_by(|id| id.as_str().cmp(endpoint))
                .is_ok()
        })
    }

    pub(super) fn check_private_tcp_abort(&self, host: &HostMove) -> Result<()> {
        if let Some(claim) = &self.private_tcp_abort {
            anyhow::ensure!(
                self.disposition == FleetPhase::Aborted
                    && claim.fleet.phase == FleetPhase::Aborted
                    && claim.fleet.identity == self.identity
                    && claim.daemon == self.daemon
                    && claim.reservations_sha256 == self.reservations_sha256()?,
                "private TCP abort conflicts with stopped-move reservations"
            );
            self.private_tcp_selection(claim)?;
        }
        if let Some(receipt) = &self.private_tcp_receipt {
            anyhow::ensure!(
                self.private_tcp_abort.as_ref() == Some(&receipt.claim) && &receipt.host == host,
                "private TCP receipt conflicts with stopped-move custody"
            );
        }
        Ok(())
    }

    fn private_tcp_selection(
        &self,
        claim: &ConfirmPrivateTcpAbort,
    ) -> Result<Vec<(&str, SocketAddr)>> {
        anyhow::ensure!(
            !claim.endpoints.is_empty()
                && claim.endpoints.len() <= self.endpoints.len()
                && claim.endpoints.windows(2).all(|pair| pair[0] < pair[1]),
            "invalid private TCP reservation selection"
        );
        let selection: Vec<_> = self
            .endpoints
            .iter()
            .filter_map(|endpoint| match endpoint.delivery {
                Delivery::Tcp(addr) if claim.endpoints.binary_search(&endpoint.id).is_ok() => {
                    Some((endpoint.id.as_str(), addr))
                }
                _ => None,
            })
            .collect();
        anyhow::ensure!(
            selection.len() == claim.endpoints.len(),
            "private TCP abort lacks exact TCP reservations"
        );
        Ok(selection)
    }
}

impl Manager {
    pub(crate) async fn confirm_private_tcp_abort(
        &self,
        ingress: &Ingress,
        claim: ConfirmPrivateTcpAbort,
    ) -> Result<PrivateTcpAbortReceipt, MError> {
        if claim.daemon != self.inner.host_id
            || claim.fleet.phase != FleetPhase::Aborted
            || !claim.fleet.identity.valid()
        {
            return Err(invalid("invalid private stopped-move TCP abort claim"));
        }
        let _transition = self.inner.namespace_lifecycle.write().await;
        if self.recovery_fault().is_some() || self.started().at == api::DaemonStart::default().at {
            return Err(MError::MoveUnresolved);
        }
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
            .filter(|hold| hold.private_tcp_abort.as_ref() == Some(&claim))
            .ok_or(MError::MoveUnresolved)?;
        if let Some(receipt) = &hold.private_tcp_receipt {
            let receipt = receipt.clone();
            let _allocator = self.inner.endpoints.lock().unwrap();
            *self.inner.stopped_moves.lock().unwrap() = moves;
            return Ok(receipt);
        }
        if self.inner.zfs.exists(&format!("m/{}", id.machine)).await?
            || self
                .inner
                .zfs
                .exists(&format!("moves/target/{}", id.operation))
                .await?
        {
            return Err(MError::MoveUnresolved);
        }
        let ingress = ingress.private_tcp_turn().await;
        let endpoints = self.inner.endpoints.lock().unwrap();
        let selection = hold.private_tcp_selection(&claim)?;
        let ports: HashSet<_> = selection.iter().map(|(_, addr)| addr.port()).collect();
        let conflicts = |r: &EndpointRec| {
            r.machine_id == id.machine
                || claim.endpoints.binary_search(&r.id).is_ok()
                || r.host_port.is_some_and(|port| ports.contains(&port))
        };
        let mut budget = crate::store::InspectionBudget::new(
            tokio::time::Instant::now() + Duration::from_secs(5),
        );
        if endpoints
            .iter()
            .any(|(key, r)| key != &r.id || conflicts(r))
            || store
                .inspect::<EndpointRec>("endpoints", &mut budget)?
                .iter()
                .any(|(key, r)| key != &r.id || conflicts(r))
        {
            return Err(MError::MoveUnresolved);
        }
        let probes = selection
            .iter()
            .map(|(name, address)| ingress.hold(name, *address))
            .collect::<Result<Vec<_>>>()?;
        for kind in [RECORDS, STOPPED_MOVE_ADDRESS_HOLDS, "endpoints"] {
            store.sync_dir(kind)?;
        }
        let receipt = PrivateTcpAbortReceipt {
            claim,
            host: host.clone(),
        };
        let machine = &receipt.host.identity.machine;
        hold.private_tcp_receipt = Some(receipt.clone());
        let next = MoveReaders::from_records(
            moves.records,
            moves.address_holds.records,
            &self.inner.host_id,
        )?;
        store.put_durable(
            STOPPED_MOVE_ADDRESS_HOLDS,
            machine,
            &next.address_holds.records[machine],
        )?;
        drop(probes);
        *self.inner.stopped_moves.lock().unwrap() = next;
        drop(endpoints);
        drop(ingress);
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::tests::{harness_config, Harness};
    use briqyard_api::listeners::Listeners;
    use briqyard_api::move_reader::FleetMove;
    use std::net::TcpListener;
    use std::ops::RangeInclusive;
    use std::os::unix::net::UnixDatagram;
    use std::sync::atomic::Ordering::Relaxed;

    fn implicit_tcp_ports() -> RangeInclusive<u16> {
        #[cfg(target_os = "linux")]
        {
            let bounds = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
            let mut bounds = bounds
                .split_whitespace()
                .map(|bound| bound.parse::<u16>().unwrap());
            bounds.next().unwrap()..=bounds.next().unwrap()
        }
        #[cfg(not(target_os = "linux"))]
        {
            49152..=65535
        }
    }

    /// Binds `addr` once it is free. A test that spawns a process while a socket is open
    /// forks a child that holds its copy until it execs, so a port can stay taken for an
    /// instant after its socket is dropped here.
    fn rebind(addr: std::net::SocketAddr) -> TcpListener {
        try_rebind(addr).unwrap_or_else(|error| panic!("{addr} was not released: {error}"))
    }

    fn try_rebind(addr: std::net::SocketAddr) -> std::io::Result<TcpListener> {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match Listeners::hold_unbound_tcp(addr) {
                Ok(listener) => return Ok(listener),
                Err(error) if std::time::Instant::now() >= deadline => return Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    fn distinct_explicit_listeners() -> [TcpListener; 3] {
        static NEXT: Mutex<u16> = Mutex::new(20000);
        let mut next = NEXT.lock().unwrap();
        let implicit = implicit_tcp_ports();
        std::array::from_fn(|_| {
            (1024..=u16::MAX)
                .find_map(|_| {
                    let port = *next;
                    *next = port.checked_add(1).unwrap_or(1024);
                    if implicit.contains(&port) {
                        return None;
                    }
                    match TcpListener::bind(("127.0.0.1", port)) {
                        Ok(listener) => Some(listener),
                        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => None,
                        Err(err) => panic!("binding private TCP fixture port {port}: {err}"),
                    }
                })
                .expect("no unprivileged TCP fixture port outside the implicit range")
        })
    }

    struct Fixture {
        h: Harness,
        host: HostMove,
        claim: ConfirmPrivateTcpAbort,
        addrs: [SocketAddr; 3],
        made: DateTime<Utc>,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with_selection(2).await
        }

        async fn with_selection(selected: usize) -> Self {
            let h = harness_config(|cfg| cfg.ingress.tcp_ports = "1-65535".into()).await;
            let host = HostMove {
                format: Format::V1,
                identity: MoveIdentity {
                    operation: "mv_1".into(),
                    machine: "m_1".into(),
                    namespace: "private_target".into(),
                    stopped_version: 9,
                    source: "h_1".into(),
                    target: "h_2".into(),
                    endpoints: ["ep_a", "ep_b", "ep_c"].map(str::to_owned).into(),
                },
                daemon: h.m.inner.host_id.clone(),
                phase: HostPhase::TargetAborted,
                cleanup_parent_guid: None,
            };
            let sockets = distinct_explicit_listeners();
            let addrs = sockets
                .each_ref()
                .map(|socket| socket.local_addr().unwrap());
            let made = Utc::now();
            let endpoints: Vec<_> = host
                .identity
                .endpoints
                .iter()
                .zip(addrs)
                .map(|(id, addr)| {
                    serde_json::json!({
                        "id": id, "created_at": made, "guest_port": 80,
                        "delivery": {"tcp": addr},
                    })
                })
                .collect();
            let mut hold: AddressHold = serde_json::from_value(serde_json::json!({
                "format": "v1",
                "identity": host.identity,
                "daemon": host.daemon,
                "disposition": "aborted",
                "subnet": {"index": 0, "cidr": h.m.inner.range.subnet(0).unwrap().cidr(), "created_at": made},
                "endpoints": endpoints,
            }))
            .unwrap();
            let claim = ConfirmPrivateTcpAbort {
                fleet: FleetMove {
                    format: Format::V1,
                    identity: host.identity.clone(),
                    phase: FleetPhase::Aborted,
                },
                daemon: host.daemon.clone(),
                reservations_sha256: hold.reservations_sha256().unwrap(),
                endpoints: host.identity.endpoints[..selected].to_vec(),
            };
            hold.private_tcp_abort = Some(claim.clone());
            let s = &h.m.inner.store;
            let key = &host.identity.machine;
            s.put_durable(RECORDS, key, &host).unwrap();
            s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
                .unwrap();
            h.m.load_records(true).unwrap();
            h.m.inner.started.lock().unwrap().at = Utc::now();
            Self {
                h,
                host,
                claim,
                addrs,
                made,
            }
        }

        fn ingress(&self, listeners: Arc<Listeners>) -> Ingress {
            Ingress::new(
                self.h.m.clone(),
                "127.0.0.1",
                "",
                Duration::from_secs(1),
                listeners,
            )
        }

        fn ordinary(&self, id: &str, port: u16) -> EndpointRec {
            EndpointRec {
                id: id.into(),
                machine_id: self.host.identity.machine.clone(),
                namespace: self.host.identity.namespace.clone(),
                port: 80,
                protocol: "tcp".into(),
                host_port: Some(port),
                host: String::new(),
                created_at: self.made,
            }
        }

        fn held(&self, index: usize) -> bool {
            let mut ports = Vec::new();
            self.h.m.stopped_move_tcp_ports(&mut ports);
            ports.contains(&self.addrs[index].port())
        }

        async fn settle(&self, ingress: &Ingress) -> Result<PrivateTcpAbortReceipt, MError> {
            self.h
                .m
                .confirm_private_tcp_abort(ingress, self.claim.clone())
                .await
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn private_tcp_fixtures_do_not_use_implicit_local_ports() {
        let ephemeral = implicit_tcp_ports();
        let fixture = Fixture::new().await;
        assert!(fixture
            .addrs
            .iter()
            .all(|addr| !ephemeral.contains(&addr.port())));
    }

    #[tokio::test]
    async fn inherited_wrong_tuple_and_other_name_busy_tuple_cannot_clear_ports() {
        let f = Fixture::new().await;
        let notify_dir = tempfile::tempdir().unwrap();
        let notify = notify_dir.path().join("notify");
        let receiver = UnixDatagram::bind(&notify).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let socket = rebind(f.addrs[2]);
        let listeners = Arc::new(Listeners::new(
            vec![("ep_a".into(), socket.into())],
            Some(notify.to_str().unwrap().into()),
        ));
        assert!(f.settle(&f.ingress(listeners.clone())).await.is_err());
        assert!(listeners.has_inherited("ep_a"));
        let mut message = [0; 512];
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!((0..3).all(|i| f.held(i)));
        drop(listeners);

        let busy = rebind(f.addrs[1]);
        let ing = f.ingress(Arc::new(Listeners::none()));
        let refusal = f.settle(&ing).await.unwrap_err();
        assert!((0..3).all(|i| f.held(i)));
        if let Err(error) = try_rebind(f.addrs[0]) {
            let output = std::process::Command::new("ss")
                .args(["-Htanpe", "sport", "=", &format!(":{}", f.addrs[0].port())])
                .output();
            let sockets = output
                .as_ref()
                .map(|out| String::from_utf8_lossy(&out.stdout))
                .unwrap_or_default();
            panic!(
                "probe rebind {} failed: {error}; settle: {refusal:?}; test pid: {}; sockets:\n{sockets}",
                f.addrs[0],
                std::process::id()
            );
        }
        drop(busy);
        let changed_bind = Ingress::new(
            f.h.m.clone(),
            "127.0.0.2",
            "",
            Duration::from_secs(1),
            Arc::new(Listeners::none()),
        );
        assert!(f.settle(&changed_bind).await.is_err());
        assert!(f.held(0) && f.held(1));
        assert_eq!(f.settle(&ing).await.unwrap().claim, f.claim);
        assert!(!f.held(0) && !f.held(1) && f.held(2));
        rebind(f.addrs[0]);
        rebind(f.addrs[1]);
    }

    #[tokio::test]
    async fn an_ordinary_map_or_disk_row_prevents_private_release() {
        let f = Fixture::new().await;
        let ing = f.ingress(Arc::new(Listeners::none()));
        let old = f.ordinary("ep_a", f.addrs[0].port());
        let s = &f.h.m.inner.store;
        let endpoints = &f.h.m.inner.endpoints;
        let mut bad = f.claim.clone();
        bad.endpoints.reverse();
        assert!(f.h.m.confirm_private_tcp_abort(&ing, bad).await.is_err());
        let mut hold = s
            .get::<AddressHold>(STOPPED_MOVE_ADDRESS_HOLDS, &f.host.identity.machine)
            .unwrap()
            .unwrap();
        hold.private_tcp_abort = None;
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, &f.host.identity.machine, &hold)
            .unwrap();
        assert!(f.settle(&ing).await.is_err());
        hold.private_tcp_abort = Some(f.claim.clone());
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, &f.host.identity.machine, &hold)
            .unwrap();
        endpoints
            .lock()
            .unwrap()
            .insert(old.id.clone(), old.clone());
        assert!(f.settle(&ing).await.is_err());
        endpoints.lock().unwrap().remove(&old.id);
        s.put_durable("endpoints", &old.id, &old).unwrap();
        assert!(f.settle(&ing).await.is_err());
        assert!(f.held(0) && f.held(1));
        s.delete_durable("endpoints", &old.id).unwrap();
        let mut wrong_key = f.ordinary("ep_other", 1);
        wrong_key.machine_id = "m_other".into();
        wrong_key.namespace = "other".into();
        s.put_durable("endpoints", "ep_a", &wrong_key).unwrap();
        assert!(f.settle(&ing).await.is_err());
        s.delete_durable("endpoints", "ep_a").unwrap();
        f.settle(&ing).await.unwrap();
        ing.add(old.clone()).await.unwrap();
        rebind(f.addrs[0]);
        s.put_durable("endpoints", &old.id, &old).unwrap();
        assert!(f.h.m.load_records(true).is_err());
    }

    #[tokio::test]
    async fn tcp_release_reloads_only_after_sync_and_replay_skips_reissued_sockets() {
        let f = Fixture::new().await;
        let ing = f.ingress(Arc::new(Listeners::none()));
        let s = &f.h.m.inner.store;
        s.fail_sync_after.store(3, Relaxed);
        s.fail_next_sync.store(true, Relaxed);
        assert!(f.settle(&ing).await.is_err());
        assert!(f.held(0) && f.held(1));
        s.fail_next_sync.store(true, Relaxed);
        assert!(f.h.m.load_records(true).is_err());
        assert!(f.held(0) && f.held(1));
        f.h.m.load_records(true).unwrap();
        assert!(!f.held(0) && !f.held(1) && f.held(2));

        let mut sentinel = f.ordinary("ep_sentinel", f.addrs[0].port());
        sentinel.machine_id = "m_sentinel".into();
        sentinel.namespace = "sentinel".into();
        s.put_durable("endpoints", &sentinel.id, &sentinel).unwrap();
        f.h.m.load_records(true).unwrap();
        ing.add(sentinel.clone()).await.unwrap();
        assert!(Listeners::hold_unbound_tcp(f.addrs[0]).is_err());
        f.h.pool.calls();
        for _ in 0..2 {
            assert_eq!(f.settle(&ing).await.unwrap().host, f.host);
        }
        assert!(f.h.pool.calls().is_empty());
        assert_eq!(f.h.m.endpoint(&sentinel.id), Some(sentinel));
        assert!(Listeners::hold_unbound_tcp(f.addrs[0]).is_err());
        assert!(f.h.m.check_move_endpoint("ep_a").is_err());
        assert!(f.h.m.check_move_namespace("private_target").is_err());
        assert_eq!(f.h.m.stopped_move_custody_report(), Some(true));
        let mut subnets = Vec::new();
        f.h.m.stopped_move_subnets(&mut subnets);
        assert_eq!(subnets, [0]);
        ing.stop_accepting();
    }

    #[tokio::test]
    async fn hold_budget_excludes_only_settled_private_reservations() {
        let f = Fixture::with_selection(3).await;
        let m = &f.h.m;
        let s = &m.inner.store;
        let key = &f.host.identity.machine;
        let mut hold = s
            .get::<AddressHold>(STOPPED_MOVE_ADDRESS_HOLDS, key)
            .unwrap()
            .unwrap();
        let claim = ConfirmPrivateSubnetAbort {
            fleet: f.claim.fleet.clone(),
            daemon: f.claim.daemon.clone(),
            reservations_sha256: f.claim.reservations_sha256.clone(),
        };
        hold.private_subnet_abort = Some(claim.clone());
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
            .unwrap();
        m.load_records(true).unwrap();
        let counts = || {
            let report = m.stopped_move_address_holds_report().unwrap();
            (report.tcp_ports.held, report.subnets.held)
        };
        assert_eq!(counts(), (Some(3), Some(1)));
        f.settle(&f.ingress(Arc::new(Listeners::none())))
            .await
            .unwrap();
        assert_eq!(counts(), (Some(0), Some(1)));
        m.confirm_private_subnet_abort(claim).await.unwrap();
        m.load_records(true).unwrap();
        assert_eq!(counts(), (Some(0), Some(0)));
        assert_eq!(m.stopped_move_custody_report(), Some(true));
    }

    #[tokio::test]
    async fn subnet_abort_waits_for_every_tcp_reservation_and_leaves_reused_ports_alone() {
        let f = Fixture::with_selection(3).await;
        let m = &f.h.m;
        let s = &m.inner.store;
        let ing = f.ingress(Arc::new(Listeners::none()));
        let key = &f.host.identity.machine;
        let mut hold = s
            .get::<AddressHold>(STOPPED_MOVE_ADDRESS_HOLDS, key)
            .unwrap()
            .unwrap();
        let claim = ConfirmPrivateSubnetAbort {
            fleet: f.claim.fleet.clone(),
            daemon: f.claim.daemon.clone(),
            reservations_sha256: f.claim.reservations_sha256.clone(),
        };
        hold.private_subnet_abort = Some(claim.clone());
        hold.private_tcp_abort.as_mut().unwrap().endpoints.pop();
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
            .unwrap();
        assert!(MoveReaders::load(s, &m.inner.host_id).is_err());
        hold.private_tcp_abort = Some(f.claim.clone());
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &hold)
            .unwrap();
        m.load_records(true).unwrap();

        let mut subnets = Vec::new();
        m.stopped_move_subnets(&mut subnets);
        assert_eq!(subnets, [0]);
        assert!(m.confirm_private_subnet_abort(claim.clone()).await.is_err());
        f.settle(&ing).await.unwrap();
        assert!((0..3).all(|i| !f.held(i)));

        let mut sentinel = f.ordinary("ep_sentinel", f.addrs[0].port());
        sentinel.machine_id = "m_sentinel".into();
        sentinel.namespace = "sentinel".into();
        s.put_durable("endpoints", &sentinel.id, &sentinel).unwrap();
        m.load_records(true).unwrap();
        ing.add(sentinel.clone()).await.unwrap();
        assert!(Listeners::hold_unbound_tcp(f.addrs[0]).is_err());
        assert_eq!(
            m.confirm_private_subnet_abort(claim.clone())
                .await
                .unwrap()
                .claim,
            claim
        );
        m.load_records(true).unwrap();
        subnets.clear();
        m.stopped_move_subnets(&mut subnets);
        assert!(subnets.is_empty());
        assert_eq!(m.endpoint(&sentinel.id), Some(sentinel));
        assert!(Listeners::hold_unbound_tcp(f.addrs[0]).is_err());
        assert!(m.check_move_endpoint("ep_a").is_err());
        assert!(m.check_move_namespace("private_target").is_err());
        assert_eq!(m.stopped_move_custody_report(), Some(true));
        assert_eq!(
            m.confirm_private_subnet_abort(claim).await.unwrap().host,
            f.host
        );
        assert!(Listeners::hold_unbound_tcp(f.addrs[0]).is_err());
        ing.stop_accepting();

        let mut incomplete = s
            .get::<AddressHold>(STOPPED_MOVE_ADDRESS_HOLDS, key)
            .unwrap()
            .unwrap();
        incomplete.private_tcp_receipt = None;
        s.put_durable(STOPPED_MOVE_ADDRESS_HOLDS, key, &incomplete)
            .unwrap();
        assert!(MoveReaders::load(s, &m.inner.host_id).is_err());
    }
}
