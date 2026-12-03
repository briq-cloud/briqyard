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
    flows: Counter,
    packets: Counter,
}

impl MachineObservation {
    fn set_tag(&mut self, tag: Option<u32>) {
        if self.tag != tag {
            self.tag = tag;
            self.measures = Default::default();
            self.telemetry.destinations_address = None;
            self.telemetry.destinations_port = None;
            self.flows.at = None;
            self.packets.at = None;
        }
    }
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
    machines: HashMap<u32, MachineDistinct>,
    host_entries: usize,
}

#[derive(Default)]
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
            self.machines.entry(binding.tag).or_default();
        }
    }

    fn insert(&mut self, flow: NewFlow, config: &EgressSignals) {
        let Some(entry) = self.machines.get_mut(&flow.tag) else {
            return;
        };
        if entry.samples.len() < config.sample {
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
struct Counter {
    raw: Option<(u32, u64)>,
    at: Option<Instant>,
}

impl Counter {
    fn observe(&mut self, tag: u32, sample: Option<(u64, Instant)>, total: &mut u64) -> Reading {
        let Some((raw, at)) = sample else {
            self.at = None;
            return Reading::None;
        };
        let delta = self
            .raw
            .replace((tag, raw))
            .filter(|(previous_tag, _)| *previous_tag == tag)
            .and_then(|(_, previous)| raw.checked_sub(previous));
        *total = total.saturating_add(delta.unwrap_or(raw));
        let elapsed = self
            .at
            .replace(at)
            .map(|previous| at.duration_since(previous));
        match (delta, elapsed) {
            (Some(delta), Some(elapsed)) if !elapsed.is_zero() => {
                Reading::Exact(delta as f64 / elapsed.as_secs_f64())
            }
            _ => Reading::None,
        }
    }
}

fn distinct_reading(
    reading: SocketReading,
    evidence: Option<(usize, bool)>,
    last_exact: &mut Option<usize>,
) -> Reading {
    match (reading, evidence) {
        (SocketReading::None, _) | (_, None) => Reading::None,
        (SocketReading::Exact, Some((count, false))) => {
            *last_exact = Some(count);
            Reading::Exact(count as f64)
        }
        (_, Some((count, _))) => Reading::LowerBound(count as f64),
    }
}

fn records(manager: &Manager) -> Vec<Record> {
    manager
        .inner
        .machines
        .lock()
        .unwrap()
        .values()
        .map(|entry| entry.snapshot())
        .collect()
}

fn bindings(records: &[Record]) -> Vec<Binding> {
    super::unique_bindings(
        records
            .iter()
            .filter(|record| matches!(record.state.as_str(), state::STARTING | state::RUNNING)),
    )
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
    loop {
        tokio::time::sleep_until(next).await;
        manager.inner.events.retry_egress_events();
        let mut distinct = DistinctWindow::default();
        distinct.prepare(&bindings(&records(&manager)));
        let boundary = connection
            .close_window(&mut |flow| distinct.insert(flow, &config))
            .await;
        let counters = nft::flow_counters().await;
        let records = records(&manager);
        let actions = close_observation(
            &mut health(&manager),
            &config,
            &records,
            &distinct,
            boundary,
            &counters,
        );
        apply_actions(&manager, actions);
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

fn close_observation(
    observation: &mut Observation,
    config: &EgressSignals,
    records: &[Record],
    distinct: &DistinctWindow,
    boundary: super::drain::Boundary,
    counters: &HashMap<u32, FlowCounters>,
) -> Vec<Action> {
    observation.health.overruns += boundary.overruns;
    observation.health.tracked = distinct.tracked();
    let capped = distinct
        .machines
        .values()
        .any(|machine| machine.address_cap || machine.port_cap);
    let reading = match (boundary.reading, capped) {
        (SocketReading::Exact, true) => "lower_bound",
        (SocketReading::Exact, false) => "exact",
        (SocketReading::LowerBound, _) => "lower_bound",
        (SocketReading::None, _) => "none",
    };
    *observation.health.windows.entry(reading).or_default() += 1;
    let bindings = bindings(records);
    let existing: HashSet<_> = records.iter().map(|record| record.id.as_str()).collect();
    let running: HashSet<_> = bindings.iter().map(|binding| binding.id.as_str()).collect();
    observation.machines.retain(|id, machine| {
        if !running.contains(id.as_str()) {
            machine.set_tag(None);
        }
        existing.contains(id.as_str())
    });
    let mut actions = Vec::new();
    for binding in &bindings {
        let machine = observation.machines.entry(binding.id.clone()).or_default();
        machine.set_tag(Some(binding.tag));
        let counters = counters
            .get(&(binding.tag | nft::EGRESS_MARK))
            .copied()
            .unwrap_or_default();
        let flows = machine.flows.observe(
            binding.tag,
            counters.new_flows,
            &mut machine.telemetry.new_flows_total,
        );
        let packets = machine.packets.observe(
            binding.tag,
            counters.packets,
            &mut machine.telemetry.out_packets_total,
        );
        let evidence = distinct.machines.get(&binding.tag);
        for kind in Kind::ALL {
            let reading = match kind {
                Kind::NewFlows => flows,
                Kind::Packets => packets,
                Kind::Addresses => distinct_reading(
                    boundary.reading,
                    evidence.map(|evidence| (evidence.addresses.len(), evidence.address_cap)),
                    &mut machine.telemetry.destinations_address,
                ),
                Kind::Ports => distinct_reading(
                    boundary.reading,
                    evidence.map(|evidence| (evidence.ports.len(), evidence.port_cap)),
                    &mut machine.telemetry.destinations_port,
                ),
            };
            let measure = &mut machine.measures[kind.index()];
            match measure.update(reading, kind.threshold(config), config.sustain) {
                Some(Step::Raise { value, reading }) => {
                    let sample = evidence.map_or(&[][..], |evidence| evidence.samples.as_slice());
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
                    signal: "distinct_ports".into(),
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
            ["distinct_ports".to_string()].into_iter().collect()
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
            sample: 2,
            ..Default::default()
        };
        let binding = Binding {
            id: "m_a".into(),
            namespace: "t1".into(),
            ip: "10.64.1.2".into(),
            tag: 7,
        };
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
            &config,
        );
        let machine = &window.machines[&7];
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
    fn samples_respect_the_configured_limit_even_after_cardinality_saturates() {
        let binding = binding_for_test();
        for (sample, expected) in [(0, vec![]), (1, vec!["203.0.113.1:80/tcp"])] {
            let config = EgressSignals {
                max_tracked_host: 1,
                sample,
                ..Default::default()
            };
            let mut window = DistinctWindow::default();
            window.prepare(std::slice::from_ref(&binding));
            for (destination, port) in [("203.0.113.1", 80), ("203.0.113.2", 443)] {
                window.insert(
                    NewFlow {
                        tag: binding.tag,
                        destination: destination.parse().unwrap(),
                        protocol: 6,
                        port,
                    },
                    &config,
                );
            }
            let machine = &window.machines[&binding.tag];
            assert!(machine.address_cap && machine.port_cap);
            assert_eq!(machine.samples, expected);
        }
    }

    #[test]
    fn disabled_samples_remain_empty_in_raises_and_distinct_evidence_stays_with_its_tag() {
        let mut record = crate::machine::tests::record();
        record.state = state::RUNNING.into();
        record.egress_tag = Some(7);
        let mut records = [record];
        let config = EgressSignals {
            sustain: 1,
            distinct_addresses: 1,
            ..Default::default()
        };
        let mut distinct = DistinctWindow::default();
        distinct.prepare(&bindings(&records));
        for address in ["203.0.113.1", "203.0.113.2"] {
            distinct.insert(
                NewFlow {
                    tag: 7,
                    destination: address.parse().unwrap(),
                    protocol: 6,
                    port: 80,
                },
                &config,
            );
        }
        let actions = close_observation(
            &mut Observation::default(),
            &config,
            &records,
            &distinct,
            super::super::drain::Boundary {
                reading: SocketReading::Exact,
                overruns: 0,
            },
            &HashMap::new(),
        );
        let [Action::Raise {
            kind: Kind::Addresses,
            data,
            ..
        }] = actions.as_slice()
        else {
            panic!("expected a distinct-address raise, got {actions:?}");
        };
        assert_eq!(data["value"], json!(2.0));
        assert_eq!(data["sample"], json!([]));
        records[0].egress_tag = Some(8);
        assert!(close_observation(
            &mut Observation::default(),
            &config,
            &records,
            &distinct,
            super::super::drain::Boundary {
                reading: SocketReading::Exact,
                overruns: 0,
            },
            &HashMap::new(),
        )
        .is_empty());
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
        let flow = NewFlow {
            tag: 7,
            destination: "203.0.113.1".parse().unwrap(),
            protocol: 6,
            port: 443,
        };
        let mut window = DistinctWindow::default();
        window.prepare(&[binding]);
        window.insert(flow.clone(), &config);
        window.insert(flow, &config);
        let machine = &window.machines[&7];
        assert_eq!(machine.addresses.len(), 1);
        assert!(machine.port_cap);
        assert!(!machine.address_cap);
        assert_eq!(window.tracked(), 1);
    }

    #[test]
    fn counters_need_a_matching_tag_baseline_and_advance_by_actual_time() {
        let now = Instant::now();
        let mut counter = Counter::default();
        let mut total = 0;
        assert_eq!(
            counter.observe(7, Some((100, now)), &mut total),
            Reading::None
        );
        assert_eq!(total, 100);
        let later = now + Duration::from_secs(20);
        assert_eq!(
            counter.observe(7, Some((300, later)), &mut total),
            Reading::Exact(10.0)
        );
        assert_eq!(total, 300);
        assert_eq!(counter.observe(7, None, &mut total), Reading::None);
        assert_eq!(total, 300);
        assert_eq!(
            counter.observe(7, Some((360, later + Duration::from_secs(20))), &mut total),
            Reading::None
        );
        assert_eq!(total, 360);
        assert_eq!(
            counter.observe(8, Some((450, later + Duration::from_secs(30))), &mut total),
            Reading::None
        );
        assert_eq!(total, 810);
    }

    #[tokio::test]
    async fn raw_metric_values_survive_stops_and_do_not_follow_reused_addresses() {
        let h = crate::machine::tests::harness("10.64.0.0/22", 4096).await;
        let a = h.add("m_a", state::RUNNING, 256);
        a.rec.lock().unwrap().egress_tag = Some(7);
        let mut now = Instant::now();
        let mut close = |values: &[(u32, Option<u64>, Option<u64>)]| {
            now += Duration::from_secs(10);
            let counters = values
                .iter()
                .map(|&(tag, flows, packets)| {
                    (
                        tag | nft::EGRESS_MARK,
                        FlowCounters {
                            new_flows: flows.map(|n| (n, now)),
                            packets: packets.map(|n| (n, now)),
                        },
                    )
                })
                .collect();
            let records = records(&h.m);
            let actions = close_observation(
                &mut health(&h.m),
                &EgressSignals::default(),
                &records,
                &DistinctWindow::default(),
                super::super::drain::Boundary {
                    reading: SocketReading::None,
                    overruns: 0,
                },
                &counters,
            );
            assert!(actions.is_empty());
        };
        let assert_metrics = |id, flows, packets| {
            let text = h.m.metrics();
            let labels = format!("machine=\"{id}\",namespace=\"t1\",name=\"db\"");
            for (series, value) in [("new_flows_total", flows), ("out_packets_total", packets)] {
                let line = format!("briqyard_machine_internet_{series}{{{labels}}} {value}");
                assert!(text.lines().any(|actual| actual == line), "missing {line}");
            }
        };
        close(&[(7, Some(100), Some(500))]);
        assert_metrics("m_a", 100, 500);

        {
            let mut record = a.rec.lock().unwrap();
            record.state = state::STOPPED.into();
            record.egress_tag = None;
        }
        let b = h.add("m_b", state::RUNNING, 256);
        b.rec.lock().unwrap().egress_tag = Some(8);
        assert_eq!(a.snapshot().ip, b.snapshot().ip);
        close(&[(7, Some(1000), Some(5000))]);
        assert_metrics("m_a", 100, 500);
        assert_metrics("m_b", 0, 0);
        close(&[(7, Some(1000), Some(5000)), (8, Some(20), None)]);
        assert_metrics("m_b", 20, 0);

        {
            let mut record = b.rec.lock().unwrap();
            record.state = state::STOPPED.into();
            record.egress_tag = None;
        }
        {
            let mut record = a.rec.lock().unwrap();
            record.state = state::RUNNING.into();
            record.egress_tag = Some(9);
        }
        close(&[(9, Some(5), Some(10))]);
        assert_metrics("m_a", 105, 510);
        close(&[(9, None, Some(40))]);
        assert_metrics("m_a", 105, 540);
        close(&[(9, Some(15), None)]);
        assert_metrics("m_a", 115, 540);
        assert_metrics("m_b", 20, 0);

        h.m.inner.machines.lock().unwrap().remove("m_b");
        close(&[]);
        assert!(!health(&h.m).machines.contains_key("m_b"));
    }

    #[test]
    fn handover_reseeds_counters_with_the_retained_mark_but_not_a_stale_mark() {
        let mut record = crate::machine::tests::record();
        record.state = state::RUNNING.into();
        record.egress_tag = Some(7);
        let at = Instant::now();
        let mut counter_values = HashMap::from([(
            nft::EGRESS_MARK | 7,
            FlowCounters {
                new_flows: Some((100, at)),
                packets: Some((300, at)),
            },
        )]);
        let cfg = EgressSignals {
            new_flows_per_sec: 1,
            packets_per_sec: 1,
            sustain: 1,
            ..Default::default()
        };
        let close = |observation: &mut Observation,
                     record: &Record,
                     counters: &HashMap<u32, FlowCounters>| {
            close_observation(
                observation,
                &cfg,
                std::slice::from_ref(record),
                &DistinctWindow::default(),
                super::super::drain::Boundary {
                    reading: SocketReading::None,
                    overruns: 0,
                },
                counters,
            )
        };
        let mut adopted = Observation::default();
        assert!(close(&mut adopted, &record, &counter_values).is_empty());
        assert_eq!(adopted.machines[&record.id].telemetry.new_flows_total, 100);
        assert_eq!(
            adopted.machines[&record.id].telemetry.out_packets_total,
            300
        );
        record.egress_tag = Some(8);
        let mut restarted = Observation::default();
        assert!(close(&mut restarted, &record, &counter_values).is_empty());
        assert_eq!(restarted.machines[&record.id].telemetry.new_flows_total, 0);
        assert_eq!(
            restarted.machines[&record.id].telemetry.out_packets_total,
            0
        );
        counter_values.insert(
            nft::EGRESS_MARK | 8,
            FlowCounters {
                new_flows: Some((7, at)),
                packets: Some((12, at)),
            },
        );
        assert!(close(&mut restarted, &record, &counter_values).is_empty());
        assert_eq!(restarted.machines[&record.id].telemetry.new_flows_total, 7);
        assert_eq!(
            restarted.machines[&record.id].telemetry.out_packets_total,
            12
        );
    }

    #[tokio::test(start_paused = true)]
    async fn each_counter_rate_uses_its_own_completed_read() {
        let mut record = crate::machine::tests::record();
        record.state = state::RUNNING.into();
        record.egress_tag = Some(7);
        let mut observation = Observation::default();
        let config = EgressSignals {
            new_flows_per_sec: 10,
            packets_per_sec: 10,
            sustain: 1,
            ..Default::default()
        };
        let mut windows = Vec::new();
        for (flow_delay, packet_delay, flows, packets) in [(0, 8, 0, 0), (12, 2, 180, 168)] {
            let counters = nft::flow_counters_with(|name| async move {
                let (delay, count) = if name == "egress_new_flows" {
                    (flow_delay, flows)
                } else {
                    (packet_delay, packets)
                };
                tokio::time::advance(Duration::from_secs(delay)).await;
                Ok(serde_json::to_vec(&json!({"nftables": [{"set": {
                    "name": name, "family": "inet", "table": "briqyard", "type": "mark",
                    "elem": [{"elem": {"val": nft::EGRESS_MARK | 7, "counter": {"packets": count}}}]
                }}]}))?)
            })
            .await;
            windows.push(close_observation(
                &mut observation,
                &config,
                std::slice::from_ref(&record),
                &DistinctWindow::default(),
                super::super::drain::Boundary {
                    reading: SocketReading::None,
                    overruns: 0,
                },
                &counters,
            ));
        }
        assert!(windows[0].is_empty());
        assert!(
            matches!(windows[1].as_slice(), [Action::Raise { kind: Kind::Packets, data, .. }] if data["value"] == 12.0),
            "{:?}",
            windows[1]
        );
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
