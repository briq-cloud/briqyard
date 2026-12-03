//! Egress windows, thresholds and the observation state rendered on `/metrics`.

use super::drain::{Connection, SocketReading};
use crate::config::EgressSignals;
use crate::machine::{Manager, Record};
use crate::metrics::{EgressHealth, EgressMachine};
use crate::netw::conntrack::events::NewFlow;
use crate::netw::nft::{self, FlowCounters};
use briqyard_api::state;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
pub(in crate::machine) struct Observation {
    pub(super) health: EgressHealth,
    machines: BTreeMap<String, MachineObservation>,
}

#[derive(Default)]
struct MachineObservation {
    tag: Option<u32>,
    telemetry: EgressMachine,
    measures: [Measure; 4],
}

use super::Binding;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    NewFlows,
    Packets,
    Addresses,
    Ports,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::NewFlows, Kind::Packets, Kind::Addresses, Kind::Ports];

    fn index(self) -> usize {
        match self {
            Kind::NewFlows => 0,
            Kind::Packets => 1,
            Kind::Addresses => 2,
            Kind::Ports => 3,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::NewFlows => "new_flows",
            Kind::Packets => "packets",
            Kind::Addresses => "distinct_addresses",
            Kind::Ports => "distinct_ports",
        }
    }

    fn metric_name(self) -> &'static str {
        match self {
            Kind::NewFlows => "new_flows",
            Kind::Packets => "packets",
            Kind::Addresses => "address",
            Kind::Ports => "port",
        }
    }

    fn threshold(self, config: &EgressSignals) -> f64 {
        match self {
            Kind::NewFlows => config.new_flows_per_sec as f64,
            Kind::Packets => config.packets_per_sec as f64,
            Kind::Addresses => config.distinct_addresses as f64,
            Kind::Ports => config.distinct_ports as f64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reading {
    Exact(f64),
    LowerBound(f64),
    None,
}

impl Reading {
    fn name(self) -> &'static str {
        match self {
            Reading::Exact(_) => "exact",
            Reading::LowerBound(_) => "lower_bound",
            Reading::None => "none",
        }
    }
}

#[derive(Debug, PartialEq)]
enum Step {
    Raise { value: f64, reading: Reading },
    Clear,
}

#[derive(Clone, Debug, Default)]
struct Measure {
    raise_run: u32,
    clear_run: u32,
    raised_seq: Option<u64>,
}

impl Measure {
    fn update(&mut self, reading: Reading, threshold: f64, sustain: u32) -> Option<Step> {
        if threshold == 0.0 {
            self.raise_run = 0;
            self.clear_run = 0;
            return None;
        }
        match reading {
            Reading::Exact(value) | Reading::LowerBound(value) if value > threshold => {
                self.clear_run = 0;
                self.raise_run = self.raise_run.saturating_add(1);
                if self.raised_seq.is_none() && self.raise_run >= sustain {
                    self.raise_run = 0;
                    return Some(Step::Raise { value, reading });
                }
            }
            Reading::Exact(value) if value <= threshold => {
                self.raise_run = 0;
                self.clear_run = self.clear_run.saturating_add(1);
                if self.raised_seq.is_some() && self.clear_run >= sustain {
                    self.clear_run = 0;
                    return Some(Step::Clear);
                }
            }
            Reading::LowerBound(_) | Reading::None => {
                // A lower bound under the threshold proves nothing about clearing; no
                // evidence at all proves neither crossing. Both runs are consecutive-only.
                self.raise_run = 0;
                self.clear_run = 0;
            }
            Reading::Exact(_) => unreachable!(),
        }
        None
    }
}

#[derive(Debug)]
enum Action {
    Raise {
        binding: Binding,
        kind: Kind,
        data: serde_json::Value,
    },
    Clear {
        id: String,
        tag: u32,
        kind: Kind,
        raised_seq: u64,
    },
}

#[derive(Default)]
struct DistinctWindow {
    machines: HashMap<String, MachineDistinct>,
    host_entries: usize,
}

#[derive(Clone, Default)]
struct MachineDistinct {
    addresses: HashSet<Ipv4Addr>,
    ports: HashSet<(u8, u16)>,
    samples: Vec<String>,
    address_cap: bool,
    port_cap: bool,
}

impl DistinctWindow {
    fn prepare(&mut self, bindings: &[Binding]) {
        for binding in bindings {
            self.machines.entry(binding.id.clone()).or_default();
        }
    }

    fn insert(&mut self, flow: NewFlow, bindings: &HashMap<u32, Binding>, config: &EgressSignals) {
        let Some(binding) = bindings.get(&flow.tag) else {
            return;
        };
        let entry = self.machines.entry(binding.id.clone()).or_default();
        if entry.samples.len() < 32 {
            entry.samples.push(format!(
                "{}:{}/{}",
                flow.destination,
                flow.port,
                flow.protocol_name()
            ));
        }
        if !entry.addresses.contains(&flow.destination) {
            if entry.addresses.len() < config.max_tracked
                && self.host_entries < config.max_tracked_host
            {
                entry.addresses.insert(flow.destination);
                self.host_entries += 1;
            } else {
                entry.address_cap = true;
            }
        }
        let port = (flow.protocol, flow.port);
        if !entry.ports.contains(&port) {
            if entry.ports.len() < config.max_tracked && self.host_entries < config.max_tracked_host
            {
                entry.ports.insert(port);
                self.host_entries += 1;
            } else {
                entry.port_cap = true;
            }
        }
    }

    fn tracked(&self) -> usize {
        self.machines
            .values()
            .map(|machine| machine.addresses.len() + machine.ports.len())
            .sum()
    }
}

#[derive(Default)]
struct CounterBaseline {
    at: Option<Instant>,
    values: HashMap<u32, (String, FlowCounters)>,
}

#[derive(Clone, Copy)]
struct CounterWindow {
    flows: Reading,
    packets: Reading,
    flow_delta: u64,
    packet_delta: u64,
}

impl CounterBaseline {
    fn close(
        &mut self,
        bindings: &[Binding],
        counters: &HashMap<String, FlowCounters>,
        now: Instant,
    ) -> HashMap<String, CounterWindow> {
        let elapsed = self.at.map(|at| now.duration_since(at).as_secs_f64());
        let mut windows = HashMap::new();
        for binding in bindings {
            let current = counters.get(&binding.ip).copied();
            let previous = self.values.get(&binding.tag);
            let reading = match (previous, current, elapsed) {
                (Some((_, previous)), Some(current), Some(elapsed))
                    if elapsed > 0.0
                        && current.new_flows >= previous.new_flows
                        && current.packets >= previous.packets =>
                {
                    let flow_delta = current.new_flows - previous.new_flows;
                    let packet_delta = current.packets - previous.packets;
                    CounterWindow {
                        flows: Reading::Exact(flow_delta as f64 / elapsed),
                        packets: Reading::Exact(packet_delta as f64 / elapsed),
                        flow_delta,
                        packet_delta,
                    }
                }
                _ => CounterWindow {
                    flows: Reading::None,
                    packets: Reading::None,
                    flow_delta: 0,
                    packet_delta: 0,
                },
            };
            windows.insert(binding.id.clone(), reading);
        }
        self.values = bindings
            .iter()
            .filter_map(|binding| {
                counters
                    .get(&binding.ip)
                    .copied()
                    .map(|counters| (binding.tag, (binding.ip.clone(), counters)))
            })
            .collect();
        self.at = Some(now);
        windows
    }

    fn missing(bindings: &[Binding]) -> HashMap<String, CounterWindow> {
        bindings
            .iter()
            .map(|binding| {
                (
                    binding.id.clone(),
                    CounterWindow {
                        flows: Reading::None,
                        packets: Reading::None,
                        flow_delta: 0,
                        packet_delta: 0,
                    },
                )
            })
            .collect()
    }
}

pub(in crate::machine) async fn run(manager: Manager) {
    let config = manager.inner.cfg.egress_signals.clone();
    let period = Duration::from_secs(config.window_sec);
    let mut connection = Connection::host(Instant::now());
    let overruns = connection.reconnect(Instant::now()).await;
    {
        let mut health = health(&manager);
        health.health.overruns += overruns;
        health.health.up = connection.up();
    }
    let mut next = Instant::now() + period;
    let mut distinct = DistinctWindow::default();
    let mut counters = CounterBaseline::default();
    loop {
        tokio::time::sleep_until(next).await;
        manager.inner.events.retry_egress_events();
        let records: Vec<Record> = manager
            .inner
            .machines
            .lock()
            .unwrap()
            .values()
            .map(|entry| entry.snapshot())
            .collect();
        let bindings =
            super::unique_bindings(records.iter().filter(|record| {
                matches!(record.state.as_str(), state::STARTING | state::RUNNING)
            }));
        let by_tag: HashMap<u32, Binding> = bindings
            .iter()
            .map(|binding| (binding.tag, binding.clone()))
            .collect();
        distinct.prepare(&bindings);
        let boundary = connection
            .close_window(&mut |flow| distinct.insert(flow, &by_tag, &config))
            .await;
        let tables = nft::flow_counters().await;
        let now = Instant::now();
        let counter_windows = match &tables {
            Ok(tables) => counters.close(&bindings, tables, now),
            Err(error) => {
                tracing::warn!(err = %error, "egress flow counter read failed");
                CounterBaseline::missing(&bindings)
            }
        };
        let tracked = distinct.tracked();
        let capped = distinct
            .machines
            .values()
            .any(|machine| machine.address_cap || machine.port_cap);
        let actions = close_observation(
            &manager,
            &config,
            &bindings,
            &distinct,
            boundary,
            &counter_windows,
            tracked,
            capped,
        );
        apply_actions(&manager, actions);
        distinct = DistinctWindow::default();
        let overruns = connection.reconnect(Instant::now()).await;
        let mut health = health(&manager);
        health.health.overruns += overruns;
        health.health.up = connection.up();
        next = Instant::now() + period;
    }
}

fn health(manager: &Manager) -> std::sync::MutexGuard<'_, Observation> {
    manager.inner.egress_observation.lock().unwrap()
}

#[allow(clippy::too_many_arguments)]
fn close_observation(
    manager: &Manager,
    config: &EgressSignals,
    bindings: &[Binding],
    distinct: &DistinctWindow,
    boundary: super::drain::Boundary,
    counters: &HashMap<String, CounterWindow>,
    tracked: usize,
    capped: bool,
) -> Vec<Action> {
    let mut observation = manager.inner.egress_observation.lock().unwrap();
    observation.health.overruns += boundary.overruns;
    observation.health.tracked = tracked;
    let reading = match (boundary.reading, capped) {
        (SocketReading::Exact, true) => "lower_bound",
        (SocketReading::Exact, false) => "exact",
        (SocketReading::LowerBound, _) => "lower_bound",
        (SocketReading::None, _) => "none",
    };
    *observation.health.windows.entry(reading).or_default() += 1;
    let running: HashSet<&str> = bindings.iter().map(|binding| binding.id.as_str()).collect();
    observation
        .machines
        .retain(|id, _| running.contains(id.as_str()));
    let mut actions = Vec::new();
    for binding in bindings {
        let machine = observation.machines.entry(binding.id.clone()).or_default();
        if machine.tag != Some(binding.tag) {
            machine.tag = Some(binding.tag);
            machine.measures = Default::default();
            machine.telemetry.destinations_address = None;
            machine.telemetry.destinations_port = None;
        }
        let counters = counters.get(&binding.id).copied().unwrap_or(CounterWindow {
            flows: Reading::None,
            packets: Reading::None,
            flow_delta: 0,
            packet_delta: 0,
        });
        machine.telemetry.new_flows_total += counters.flow_delta;
        machine.telemetry.out_packets_total += counters.packet_delta;
        let evidence = distinct
            .machines
            .get(&binding.id)
            .cloned()
            .unwrap_or_default();
        for kind in Kind::ALL {
            let reading = match kind {
                Kind::NewFlows => counters.flows,
                Kind::Packets => counters.packets,
                Kind::Addresses | Kind::Ports => {
                    let capped = match kind {
                        Kind::Addresses => evidence.address_cap,
                        Kind::Ports => evidence.port_cap,
                        _ => unreachable!(),
                    };
                    let count = match kind {
                        Kind::Addresses => evidence.addresses.len(),
                        Kind::Ports => evidence.ports.len(),
                        _ => unreachable!(),
                    };
                    match (boundary.reading, capped) {
                        (SocketReading::Exact, false) => Reading::Exact(count as f64),
                        (SocketReading::None, _) => Reading::None,
                        _ => Reading::LowerBound(count as f64),
                    }
                }
            };
            if kind == Kind::Addresses && matches!(reading, Reading::Exact(_)) {
                machine.telemetry.destinations_address = Some(evidence.addresses.len());
            }
            if kind == Kind::Ports && matches!(reading, Reading::Exact(_)) {
                machine.telemetry.destinations_port = Some(evidence.ports.len());
            }
            let measure = &mut machine.measures[kind.index()];
            match measure.update(reading, kind.threshold(config), config.sustain) {
                Some(Step::Raise { value, reading }) => {
                    let sample: Vec<String> = evidence
                        .samples
                        .iter()
                        .take(config.sample)
                        .cloned()
                        .collect();
                    actions.push(Action::Raise {
                        binding: binding.clone(),
                        kind,
                        data: json!({
                            "signal": kind.name(),
                            "value": value,
                            "threshold": kind.threshold(config),
                            "window_sec": config.window_sec,
                            "reading": reading.name(),
                            "sample": sample,
                        }),
                    });
                }
                Some(Step::Clear) => {
                    if let Some(raised_seq) = measure.raised_seq {
                        actions.push(Action::Clear {
                            id: binding.id.clone(),
                            tag: binding.tag,
                            kind,
                            raised_seq,
                        });
                    }
                }
                None => {}
            }
        }
    }
    actions
}

fn apply_actions(manager: &Manager, actions: Vec<Action>) {
    for action in actions {
        match action {
            Action::Raise {
                binding,
                kind,
                data,
            } => {
                if let Some(seq) = manager.inner.events.raise_egress(
                    &binding.id,
                    &binding.namespace,
                    binding.tag,
                    kind.name(),
                    data,
                ) {
                    let mut observation = manager.inner.egress_observation.lock().unwrap();
                    if let Some(machine) = observation.machines.get_mut(&binding.id) {
                        if machine.tag == Some(binding.tag) {
                            machine.measures[kind.index()].raised_seq = Some(seq);
                            machine.telemetry.signals.insert(kind.metric_name().into());
                        }
                    }
                }
            }
            Action::Clear {
                id,
                tag,
                kind,
                raised_seq,
            } => {
                if manager
                    .inner
                    .events
                    .clear_egress(&id, kind.name(), raised_seq)
                {
                    let mut observation = manager.inner.egress_observation.lock().unwrap();
                    if let Some(machine) = observation.machines.get_mut(&id) {
                        if machine.tag == Some(tag) {
                            machine.measures[kind.index()].raised_seq = None;
                            machine.telemetry.signals.remove(kind.metric_name());
                        }
                    }
                }
            }
        }
    }
}

pub(in crate::machine) fn metrics(
    manager: &Manager,
) -> (EgressHealth, BTreeMap<String, EgressMachine>) {
    let mut observation = manager.inner.egress_observation.lock().unwrap();
    refresh_signal_metrics(
        &mut observation,
        &manager.inner.events.egress_signals().unwrap_or_default(),
    );
    (
        observation.health.clone(),
        observation
            .machines
            .iter()
            .map(|(id, machine)| (id.clone(), machine.telemetry.clone()))
            .collect(),
    )
}

fn refresh_signal_metrics(observation: &mut Observation, cut: &briqyard_api::EgressSignals) {
    for machine in observation.machines.values_mut() {
        machine.telemetry.signals.clear();
    }
    for raised in &cut.raised {
        if let Some(machine) = observation.machines.get_mut(&raised.machine_id) {
            machine.telemetry.signals.insert(raised.signal.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_metrics_are_rebuilt_from_the_current_event_cut() {
        let mut observation = Observation::default();
        let machine = observation.machines.entry("m_a".into()).or_default();
        machine.telemetry.signals = ["new_flows".into(), "packets".into()].into_iter().collect();
        observation.machines.entry("m_b".into()).or_default();
        refresh_signal_metrics(
            &mut observation,
            &briqyard_api::EgressSignals {
                raised: vec![briqyard_api::RaisedEgressSignal {
                    machine_id: "m_b".into(),
                    namespace: "t1".into(),
                    signal: "port".into(),
                    raised_seq: 9,
                    raised_at: "2026-10-20T14:00:00Z".parse().unwrap(),
                    data: json!({}),
                }],
                ..Default::default()
            },
        );
        assert!(observation.machines["m_a"].telemetry.signals.is_empty());
        assert_eq!(
            observation.machines["m_b"].telemetry.signals,
            ["port".to_string()].into_iter().collect()
        );
        refresh_signal_metrics(&mut observation, &Default::default());
        assert!(observation.machines["m_b"].telemetry.signals.is_empty());
    }

    #[test]
    fn sustain_exact_lower_bound_and_none_have_the_contract_states() {
        let mut measure = Measure::default();
        assert_eq!(measure.update(Reading::Exact(11.0), 10.0, 2), None);
        assert_eq!(
            measure.update(Reading::Exact(12.0), 10.0, 2),
            Some(Step::Raise {
                value: 12.0,
                reading: Reading::Exact(12.0),
            })
        );
        measure.raised_seq = Some(9);
        assert_eq!(measure.update(Reading::Exact(13.0), 10.0, 2), None);
        assert_eq!(measure.update(Reading::LowerBound(0.0), 10.0, 2), None);
        assert_eq!(measure.raise_run, 0);
        assert_eq!(measure.clear_run, 0);
        assert_eq!(measure.update(Reading::Exact(0.0), 10.0, 2), None);
        assert_eq!(measure.update(Reading::None, 10.0, 2), None);
        assert_eq!(measure.clear_run, 0);
        assert_eq!(measure.update(Reading::Exact(0.0), 10.0, 2), None);
        assert_eq!(
            measure.update(Reading::Exact(0.0), 10.0, 2),
            Some(Step::Clear)
        );
    }

    #[test]
    fn a_lower_bound_can_raise_but_cannot_clear() {
        let mut measure = Measure::default();
        assert_eq!(measure.update(Reading::LowerBound(20.0), 10.0, 2), None);
        assert_eq!(
            measure.update(Reading::LowerBound(21.0), 10.0, 2),
            Some(Step::Raise {
                value: 21.0,
                reading: Reading::LowerBound(21.0),
            })
        );
        measure.raised_seq = Some(5);
        for _ in 0..4 {
            assert_eq!(measure.update(Reading::LowerBound(0.0), 10.0, 1), None);
            assert_eq!(measure.raised_seq, Some(5));
        }
    }

    #[test]
    fn caps_are_per_measure_and_samples_stay_bounded_and_ordered() {
        let config = EgressSignals {
            max_tracked: 1,
            max_tracked_host: 10,
            sample: 1,
            ..Default::default()
        };
        let binding = Binding {
            id: "m_a".into(),
            namespace: "t1".into(),
            ip: "10.64.1.2".into(),
            tag: 7,
        };
        let bindings = HashMap::from([(7, binding.clone())]);
        let mut window = DistinctWindow::default();
        window.prepare(&[binding]);
        for (destination, port) in [("203.0.113.1", 80), ("203.0.113.2", 443)] {
            window.insert(
                NewFlow {
                    tag: 7,
                    destination: destination.parse().unwrap(),
                    protocol: 6,
                    port,
                },
                &bindings,
                &config,
            );
        }
        window.insert(
            NewFlow {
                tag: 999,
                destination: "198.51.100.9".parse().unwrap(),
                protocol: 17,
                port: 53,
            },
            &bindings,
            &config,
        );
        let machine = &window.machines["m_a"];
        assert_eq!(machine.addresses.len(), 1);
        assert_eq!(machine.ports.len(), 1);
        assert!(machine.address_cap);
        assert!(machine.port_cap);
        assert_eq!(
            machine.samples,
            ["203.0.113.1:80/tcp", "203.0.113.2:443/tcp"]
        );
    }

    #[test]
    fn host_cap_saturates_only_new_entries() {
        let config = EgressSignals {
            max_tracked: 10,
            max_tracked_host: 1,
            ..Default::default()
        };
        let binding = Binding {
            id: "m_a".into(),
            namespace: "t1".into(),
            ip: "10.64.1.2".into(),
            tag: 7,
        };
        let bindings = HashMap::from([(7, binding.clone())]);
        let flow = NewFlow {
            tag: 7,
            destination: "203.0.113.1".parse().unwrap(),
            protocol: 6,
            port: 443,
        };
        let mut window = DistinctWindow::default();
        window.prepare(&[binding]);
        window.insert(flow.clone(), &bindings, &config);
        window.insert(flow, &bindings, &config);
        let machine = &window.machines["m_a"];
        assert_eq!(machine.addresses.len(), 1);
        assert!(machine.port_cap);
        assert!(!machine.address_cap);
        assert_eq!(window.tracked(), 1);
    }

    #[test]
    fn counters_need_a_matching_tag_baseline_and_advance_by_actual_time() {
        let now = Instant::now();
        let mut baseline = CounterBaseline::default();
        let binding = Binding {
            id: "m_a".into(),
            namespace: "t1".into(),
            ip: "10.64.1.2".into(),
            tag: 7,
        };
        let tables = HashMap::from([(
            binding.ip.clone(),
            FlowCounters {
                new_flows: 100,
                packets: 500,
            },
        )]);
        let first = baseline.close(std::slice::from_ref(&binding), &tables, now);
        assert_eq!(first["m_a"].flows, Reading::None);
        let later = now + Duration::from_secs(20);
        let tables = HashMap::from([(
            binding.ip.clone(),
            FlowCounters {
                new_flows: 300,
                packets: 1500,
            },
        )]);
        let second = baseline.close(&[binding], &tables, later);
        assert_eq!(second["m_a"].flows, Reading::Exact(10.0));
        assert_eq!(second["m_a"].packets, Reading::Exact(50.0));
        assert_eq!(second["m_a"].flow_delta, 200);

        let reused = Binding {
            tag: 8,
            ..binding_for_test()
        };
        let third = baseline.close(&[reused], &tables, later + Duration::from_secs(10));
        assert_eq!(third["m_a"].flows, Reading::None);
    }

    fn binding_for_test() -> Binding {
        Binding {
            id: "m_a".into(),
            namespace: "t1".into(),
            ip: "10.64.1.2".into(),
            tag: 7,
        }
    }
}
