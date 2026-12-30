//! `/metrics` (ADR 0021): the Prometheus text exposition (0.0.4) of the host and of each
//! machine, from what the tick last measured. Rendering only: the manager gathers the figures.

use crate::zfs::Pool;
use briqyard_api as api;
use briqyard_api::metrics::{family, label_value};
use std::collections::BTreeMap;

pub mod backup_census;
pub mod copies;
mod host_health;
pub mod warm;

/// The host's figures.
#[derive(Default)]
pub struct Host {
    pub copies: copies::Copies,
    pub backup_census: backup_census::Snapshot,
    pub warm: warm::Snapshot,
    pub warm_operations: warm::Operations,
    pub by_state: BTreeMap<String, usize>,
    /// Stopped machines by why they stopped (`idle`: asleep).
    pub stopped: BTreeMap<String, usize>,
    pub suspended: usize,
    pub namespaces: usize,
    pub endpoints: usize,
    /// Committed to running machines, and what the host hands out.
    pub memory_mb: (u32, u32),
    pub cpu_millis: (u32, u32),
    /// None until the tick has read the pool.
    pub pool: Option<Pool>,
    pub conditions: Vec<api::Condition>,
    /// Events since the daemon started, by type and reason.
    pub events: BTreeMap<(&'static str, &'static str), u64>,
    /// The daemon's own counters: name, help, value.
    pub counters: Vec<(&'static str, &'static str, u64)>,
    /// The daemon's resident memory, where the system says it.
    pub resident_bytes: Option<u64>,
    /// VMM cgroup leaves at the last pass; none when it could not read them.
    pub cgroup_leaves: Option<crate::machine::Leaves>,
    pub egress: EgressHealth,
    pub health: crate::host_health::Snapshot,
}

#[derive(Clone, Debug, Default)]
pub struct EgressHealth {
    pub up: bool,
    pub overruns: u64,
    pub windows: BTreeMap<&'static str, u64>,
    pub tracked: usize,
}

#[derive(Clone, Debug, Default)]
pub struct EgressMachine {
    pub new_flows_total: u64,
    pub out_packets_total: u64,
    pub destinations_address: Option<usize>,
    pub destinations_port: Option<usize>,
    pub signals: std::collections::BTreeSet<String>,
}

/// The process's resident memory, from `VmRSS` in `/proc/self/status`; none off Linux.
pub fn resident_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    let kb: u64 = kb.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kb << 10)
}

/// One machine's figures, as the tick last measured them.
pub struct Machine {
    pub id: String,
    pub namespace: String,
    pub name: String,
    /// `gateway` for a namespace's gateway.
    pub role: Option<String>,
    pub state: String,
    /// What its counters added up to since the daemon started.
    pub counted: api::Usage,
    pub memory_bytes: u64,
    pub memory_available: bool,
    pub memory_anon_bytes: Option<u64>,
    pub memory_file_bytes: Option<u64>,
    pub balloon: Option<api::BalloonStats>,
    pub memory_limit_bytes: u64,
    pub disk_used_bytes: u64,
    pub backup_consecutive_failures: u32,
    pub restarts: u64,
    pub boot_seconds: Option<f64>,
    /// Its disks, from Firecracker's metrics (a line a minute), since the daemon started.
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub disk_throttled: u64,
    pub egress: Option<EgressMachine>,
}

impl Machine {
    /// `machine`, `namespace`, `name`, and `role` where it applies.
    fn labels(&self) -> String {
        let mut l = format!(
            "machine=\"{}\",namespace=\"{}\",name=\"{}\"",
            label_value(&self.id),
            label_value(&self.namespace),
            label_value(&self.name)
        );
        if let Some(role) = &self.role {
            l.push_str(&format!(",role=\"{}\"", label_value(role)));
        }
        l
    }
}

fn one(v: impl ToString) -> Vec<(String, String)> {
    vec![(String::new(), v.to_string())]
}

fn kinds<T: ToString>(pairs: &[(&str, T)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (format!("kind=\"{k}\""), v.to_string()))
        .collect()
}

/// A per-machine series: name, type, help, and its value of a machine (none: no sample).
type Series = (
    &'static str,
    &'static str,
    &'static str,
    fn(&Machine) -> Option<String>,
);

/// The per-machine series, but the state.
const MACHINE_SERIES: [Series; 32] = [
    (
        "briqyard_machine_internet_new_flows_total",
        "counter",
        "Outbound internet flows first marked since the daemon started.",
        |m| Some(m.egress.as_ref()?.new_flows_total.to_string()),
    ),
    (
        "briqyard_machine_internet_out_packets_total",
        "counter",
        "Original-direction packets of marked outbound internet flows.",
        |m| Some(m.egress.as_ref()?.out_packets_total.to_string()),
    ),
    (
        "briqyard_machine_cpu_seconds_total",
        "counter",
        "CPU time its cgroup used, since the daemon started.",
        |m| Some(m.counted.cpu_seconds.to_string()),
    ),
    (
        "briqyard_machine_memory_bytes",
        "gauge",
        "Memory its process holds, from its cgroup.",
        |m| m.memory_available.then(|| m.memory_bytes.to_string()),
    ),
    (
        "briqyard_machine_memory_anon_bytes",
        "gauge",
        "Anonymous memory charged to its cgroup.",
        |m| m.memory_anon_bytes.map(|n| n.to_string()),
    ),
    (
        "briqyard_machine_memory_file_bytes",
        "gauge",
        "File memory charged to its cgroup.",
        |m| m.memory_file_bytes.map(|n| n.to_string()),
    ),
    (
        "briqyard_machine_balloon_available",
        "gauge",
        "Whether the latest bounded balloon read succeeded.",
        |m| {
            m.balloon
                .as_ref()
                .map(|b| u8::from(b.status == "available").to_string())
        },
    ),
    (
        "briqyard_machine_balloon_read_timestamp_seconds",
        "gauge",
        "Host API read time, not a guest sample time.",
        |m| {
            m.balloon
                .as_ref()
                .map(|b| b.read_at.timestamp().to_string())
        },
    ),
    (
        "briqyard_machine_balloon_target_bytes",
        "gauge",
        "Balloon target pages times 4096.",
        |m| m.balloon.as_ref()?.target_bytes.map(|n| n.to_string()),
    ),
    (
        "briqyard_machine_balloon_actual_bytes",
        "gauge",
        "Balloon actual pages times 4096; reporting can reclaim at zero.",
        |m| m.balloon.as_ref()?.actual_bytes.map(|n| n.to_string()),
    ),
    (
        "briqyard_machine_balloon_guest_available_bytes",
        "gauge",
        "Advisory guest available memory; freshness unknown.",
        |m| {
            m.balloon
                .as_ref()?
                .guest_available_bytes
                .map(|n| n.to_string())
        },
    ),
    (
        "briqyard_machine_balloon_guest_free_bytes",
        "gauge",
        "Advisory guest free memory; freshness unknown.",
        |m| m.balloon.as_ref()?.guest_free_bytes.map(|n| n.to_string()),
    ),
    (
        "briqyard_machine_balloon_guest_cache_bytes",
        "gauge",
        "Advisory guest cache memory; freshness unknown.",
        |m| m.balloon.as_ref()?.guest_cache_bytes.map(|n| n.to_string()),
    ),
    (
        "briqyard_machine_balloon_stats_updates_total",
        "counter",
        "FIFO statistics updates observed since daemon start.",
        |m| m.balloon.as_ref().map(|b| b.stats_updates.to_string()),
    ),
    (
        "briqyard_machine_balloon_stats_update_failures_total",
        "counter",
        "FIFO statistics failures since daemon start.",
        |m| {
            m.balloon
                .as_ref()
                .map(|b| b.stats_update_failures.to_string())
        },
    ),
    (
        "briqyard_machine_balloon_reported_bytes_total",
        "counter",
        "Discard bytes submitted, including repeated pages; not unique reclaim.",
        |m| {
            m.balloon
                .as_ref()
                .map(|b| b.free_page_reported_bytes.to_string())
        },
    ),
    (
        "briqyard_machine_balloon_reports_total",
        "counter",
        "FIFO report submissions since daemon start.",
        |m| m.balloon.as_ref().map(|b| b.free_page_reports.to_string()),
    ),
    (
        "briqyard_machine_balloon_stats_update_observed_timestamp_seconds",
        "gauge",
        "Host observation of the last FIFO stats increment, not guest sample time.",
        |m| {
            m.balloon
                .as_ref()?
                .last_stats_update_observed_at
                .map(|t| t.timestamp().to_string())
        },
    ),
    (
        "briqyard_machine_balloon_report_failures_total",
        "counter",
        "FIFO reporting failures since daemon start.",
        |m| {
            m.balloon
                .as_ref()
                .map(|b| b.free_page_report_failures.to_string())
        },
    ),
    (
        "briqyard_machine_memory_limit_bytes",
        "gauge",
        "Its size's memory.",
        |m| Some(m.memory_limit_bytes.to_string()),
    ),
    (
        "briqyard_machine_disk_used_bytes",
        "gauge",
        "What its disks, their snapshots and its memory snapshot take on the pool.",
        |m| Some(m.disk_used_bytes.to_string()),
    ),
    (
        "briqyard_machine_backup_consecutive_failures",
        "gauge",
        "Backups failed in a row since the last success or change of policy.",
        |m| (m.backup_consecutive_failures > 0).then(|| m.backup_consecutive_failures.to_string()),
    ),
    (
        "briqyard_machine_internet_in_bytes_total",
        "counter",
        "Bytes from the internet, through the host's NAT.",
        |m| Some(m.counted.internet_in_bytes.to_string()),
    ),
    (
        "briqyard_machine_internet_out_bytes_total",
        "counter",
        "Bytes to the internet, through the host's NAT.",
        |m| Some(m.counted.internet_out_bytes.to_string()),
    ),
    (
        "briqyard_machine_ingress_in_bytes_total",
        "counter",
        "Bytes from clients of its endpoints.",
        |m| Some(m.counted.ingress_in_bytes.to_string()),
    ),
    (
        "briqyard_machine_ingress_out_bytes_total",
        "counter",
        "Bytes to clients of its endpoints.",
        |m| Some(m.counted.ingress_out_bytes.to_string()),
    ),
    (
        "briqyard_machine_egress_dropped_packets_total",
        "counter",
        "Packets its egress limits dropped.",
        |m| Some(m.counted.egress_dropped_packets.to_string()),
    ),
    (
        "briqyard_machine_disk_read_bytes_total",
        "counter",
        "Bytes its guest read from its disks.",
        |m| Some(m.disk_read_bytes.to_string()),
    ),
    (
        "briqyard_machine_disk_write_bytes_total",
        "counter",
        "Bytes its guest wrote to its disks.",
        |m| Some(m.disk_write_bytes.to_string()),
    ),
    (
        "briqyard_machine_disk_throttled_total",
        "counter",
        "Disk requests its disk limits held back.",
        |m| Some(m.disk_throttled.to_string()),
    ),
    (
        "briqyard_machine_restarts_total",
        "counter",
        "Restarts by its restart policy, since the daemon started.",
        |m| Some(m.restarts.to_string()),
    ),
    (
        "briqyard_machine_boot_seconds",
        "gauge",
        "How long its last start took, starting to running.",
        |m| m.boot_seconds.map(|s| s.to_string()),
    ),
];

/// The exposition: the host's families, then the machines'.
pub fn render(h: &Host, machines: &[Machine]) -> String {
    let mut out = String::new();
    let o = &mut out;
    h.copies.render(o);
    warm::render(o, &h.warm, &h.warm_operations);
    backup_census::render(o, &h.backup_census);
    host_health::render(o, &h.health);
    let states = h
        .by_state
        .iter()
        .map(|(s, n)| (format!("state=\"{s}\""), n.to_string()))
        .collect();
    family(
        o,
        "briqyard_machines",
        "gauge",
        "Machines on this host, by state.",
        states,
    );
    let total: usize = h.by_state.values().sum();
    family(
        o,
        "briqyard_machines_total",
        "gauge",
        "Machines on this host.",
        one(total),
    );
    // Every reason, zeros included: a sleeping count of 0 is a value, not a missing series.
    let mut stopped: BTreeMap<&str, usize> = [
        api::stop::USER,
        api::stop::IDLE,
        api::stop::EXIT,
        api::stop::HOST,
    ]
    .into_iter()
    .map(|r| (r, 0))
    .collect();
    for (reason, n) in &h.stopped {
        *stopped.entry(reason.as_str()).or_default() += n;
    }
    let stopped = stopped
        .into_iter()
        .map(|(r, n)| (format!("reason=\"{}\"", label_value(r)), n.to_string()))
        .collect();
    family(
        o,
        "briqyard_machines_stopped",
        "gauge",
        "Stopped machines, by why they stopped (idle: asleep, the next use wakes them).",
        stopped,
    );
    family(
        o,
        "briqyard_machines_suspended",
        "gauge",
        "Machines stopped with a memory snapshot.",
        one(h.suspended),
    );
    family(
        o,
        "briqyard_namespaces",
        "gauge",
        "Namespaces on this host.",
        one(h.namespaces),
    );
    family(
        o,
        "briqyard_endpoints",
        "gauge",
        "Endpoints on this host.",
        one(h.endpoints),
    );
    let (used, cap) = h.memory_mb;
    family(
        o,
        "briqyard_memory_mb",
        "gauge",
        "Memory committed to running machines, and what the host hands out.",
        kinds(&[("used", used as u64), ("capacity", cap as u64)]),
    );
    let (used, cap) = h.cpu_millis;
    family(
        o,
        "briqyard_vcpus",
        "gauge",
        "CPU-time budget of running machines in vCPU equivalents, and host capacity.",
        kinds(&[
            ("used", used as f64 / 1000.0),
            ("capacity", cap as f64 / 1000.0),
        ]),
    );
    if let Some(p) = h.pool {
        family(
            o,
            "briqyard_disk_free_mb",
            "gauge",
            "Free space in the pool, in MB.",
            one(p.free >> 20),
        );
        family(
            o,
            "briqyard_pool_bytes",
            "gauge",
            "The pool's size, what its datasets take, and what is free.",
            kinds(&[("size", p.size()), ("used", p.used), ("free", p.free)]),
        );
    }
    let conditions = h
        .conditions
        .iter()
        .map(|c| {
            (
                format!("condition=\"{}\"", c.kind),
                (c.status as u8).to_string(),
            )
        })
        .collect();
    family(
        o,
        "briqyard_host_condition",
        "gauge",
        "1 while a host condition is true.",
        conditions,
    );
    let events = h
        .events
        .iter()
        .map(|((t, r), n)| (format!("type=\"{t}\",reason=\"{r}\""), n.to_string()))
        .collect();
    family(
        o,
        "briqyard_events_total",
        "counter",
        "Events logged since the daemon started, by type and reason.",
        events,
    );
    for (name, help, n) in &h.counters {
        family(o, name, "counter", help, one(n));
    }
    if let Some(l) = h.cgroup_leaves {
        family(
            o,
            "briqyard_cgroup_leaves",
            "gauge",
            "VMM cgroup leaves on the host.",
            one(l.total),
        );
        family(
            o,
            "briqyard_cgroup_leaves_idle",
            "gauge",
            "VMM cgroup leaves with no running VMM to explain them; zero when nothing leaks.",
            one(l.idle),
        );
    }
    if let Some(n) = h.resident_bytes {
        family(
            o,
            "process_resident_memory_bytes",
            "gauge",
            "The daemon's resident memory.",
            one(n),
        );
    }
    family(
        o,
        "briqyard_egress_detector_up",
        "gauge",
        "1 while conntrack NEW events are joined.",
        one(h.egress.up as u8),
    );
    family(
        o,
        "briqyard_egress_detector_overruns_total",
        "counter",
        "Conntrack event overruns reported by the kernel.",
        one(h.egress.overruns),
    );
    family(
        o,
        "briqyard_egress_detector_windows_total",
        "counter",
        "Distinct-event windows closed, by reading.",
        ["exact", "lower_bound", "none"]
            .into_iter()
            .map(|reading| {
                (
                    format!("reading=\"{reading}\""),
                    h.egress
                        .windows
                        .get(reading)
                        .copied()
                        .unwrap_or(0)
                        .to_string(),
                )
            })
            .collect(),
    );
    family(
        o,
        "briqyard_egress_detector_tracked",
        "gauge",
        "Destination entries currently tracked.",
        one(h.egress.tracked),
    );
    for (name, kind, help, value) in MACHINE_SERIES {
        let samples = machines
            .iter()
            .filter_map(|m| value(m).map(|v| (m.labels(), v)))
            .collect();
        family(o, name, kind, help, samples);
    }
    let observed = machines
        .iter()
        .filter_map(|m| m.egress.as_ref().map(|egress| (m, egress)));
    let destinations = observed.clone().flat_map(|(m, egress)| {
        [
            ("address", egress.destinations_address),
            ("port", egress.destinations_port),
        ]
        .into_iter()
        .filter_map(|(kind, value)| {
            value.map(|value| (format!("{},kind=\"{kind}\"", m.labels()), value.to_string()))
        })
        .collect::<Vec<_>>()
    });
    family(
        o,
        "briqyard_machine_internet_destinations",
        "gauge",
        "Distinct destinations in the last exact window.",
        destinations.collect(),
    );
    let signals = observed.flat_map(|(m, egress)| {
        egress
            .signals
            .iter()
            .map(|signal| {
                (
                    format!("{},signal=\"{signal}\"", m.labels()),
                    "1".to_string(),
                )
            })
            .collect::<Vec<_>>()
    });
    family(
        o,
        "briqyard_machine_egress_signal",
        "gauge",
        "1 while an egress signal is raised.",
        signals.collect(),
    );
    let states = machines
        .iter()
        .map(|m| (format!("{},state=\"{}\"", m.labels(), m.state), "1".into()))
        .collect();
    family(
        o,
        "briqyard_machine_state",
        "gauge",
        "1 for the state it is in: one series per machine.",
        states,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use briqyard_api::metrics::check_exposition;

    fn machine(id: &str, state: &str) -> Machine {
        Machine {
            id: id.into(),
            namespace: "t1".into(),
            name: "db".into(),
            role: None,
            state: state.into(),
            counted: api::Usage {
                cpu_seconds: 2.5,
                internet_in_bytes: 1000,
                ..Default::default()
            },
            memory_bytes: 1 << 20,
            memory_available: true,
            memory_anon_bytes: None,
            memory_file_bytes: None,
            balloon: None,
            memory_limit_bytes: 512 << 20,
            disk_used_bytes: 4096,
            backup_consecutive_failures: 0,
            restarts: 1,
            boot_seconds: None,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            disk_throttled: 0,
            egress: Some(EgressMachine::default()),
        }
    }

    #[test]
    fn the_exposition_is_the_format_with_a_family_per_series() {
        let mut gw = machine("m_2", "stopped");
        gw.role = Some("gateway".into());
        gw.name = "gate\"way\\".into();
        let egress = gw.egress.as_mut().unwrap();
        egress.new_flows_total = 8;
        egress.out_packets_total = 21;
        let mut run = machine("m_1", "running");
        run.boot_seconds = Some(1.25);
        run.disk_write_bytes = 64 << 20;
        run.disk_throttled = 12;
        let egress = run.egress.as_mut().unwrap();
        egress.destinations_address = Some(3);
        egress.destinations_port = Some(7);
        egress.signals = [
            "new_flows",
            "packets",
            "distinct_addresses",
            "distinct_ports",
        ]
        .map(String::from)
        .into();
        let h = Host {
            by_state: BTreeMap::from([("running".into(), 1), ("stopped".into(), 1)]),
            stopped: BTreeMap::from([("idle".into(), 1)]),
            memory_mb: (512, 4096),
            pool: Some(Pool {
                used: 300,
                free: 700,
            }),
            counters: vec![("briqyard_boots_total", "Cold boots.", 3)],
            resident_bytes: Some(20 << 20),
            cgroup_leaves: Some(crate::machine::Leaves { total: 5, idle: 2 }),
            ..Default::default()
        };
        let text = render(&h, &[run, gw]);
        check_exposition(&text);
        let lines: Vec<&str> = text.lines().collect();
        for want in [
            r#"briqyard_machines{state="running"} 1"#,
            "briqyard_machines_total 2",
            r#"briqyard_machines_stopped{reason="idle"} 1"#,
            r#"briqyard_machines_stopped{reason="user"} 0"#,
            r#"briqyard_memory_mb{kind="capacity"} 4096"#,
            r#"briqyard_pool_bytes{kind="size"} 1000"#,
            "briqyard_boots_total 3",
            "process_resident_memory_bytes 20971520",
            "briqyard_cgroup_leaves 5",
            "briqyard_cgroup_leaves_idle 2",
            r#"briqyard_machine_cpu_seconds_total{machine="m_1",namespace="t1",name="db"} 2.5"#,
            r#"briqyard_machine_boot_seconds{machine="m_1",namespace="t1",name="db"} 1.25"#,
            r#"briqyard_machine_disk_write_bytes_total{machine="m_1",namespace="t1",name="db"} 67108864"#,
            r#"briqyard_machine_disk_throttled_total{machine="m_1",namespace="t1",name="db"} 12"#,
            r#"briqyard_machine_internet_new_flows_total{machine="m_2",namespace="t1",name="gate\"way\\",role="gateway"} 8"#,
            r#"briqyard_machine_internet_out_packets_total{machine="m_2",namespace="t1",name="gate\"way\\",role="gateway"} 21"#,
            r#"briqyard_machine_internet_destinations{machine="m_1",namespace="t1",name="db",kind="address"} 3"#,
            r#"briqyard_machine_internet_destinations{machine="m_1",namespace="t1",name="db",kind="port"} 7"#,
            r#"briqyard_machine_egress_signal{machine="m_1",namespace="t1",name="db",signal="new_flows"} 1"#,
            r#"briqyard_machine_egress_signal{machine="m_1",namespace="t1",name="db",signal="packets"} 1"#,
            r#"briqyard_machine_egress_signal{machine="m_1",namespace="t1",name="db",signal="distinct_addresses"} 1"#,
            r#"briqyard_machine_egress_signal{machine="m_1",namespace="t1",name="db",signal="distinct_ports"} 1"#,
            r#"briqyard_machine_restarts_total{machine="m_2",namespace="t1",name="gate\"way\\",role="gateway"} 1"#,
            r#"briqyard_machine_state{machine="m_2",namespace="t1",name="gate\"way\\",role="gateway",state="stopped"} 1"#,
        ] {
            assert!(lines.contains(&want), "{want}\n{text}");
        }
        // No boot measured: no sample. Families are there with no machine.
        assert_eq!(text.matches("briqyard_machine_boot_seconds{").count(), 1);
        let empty = render(&Host::default(), &[]);
        check_exposition(&empty);
        assert!(empty.contains("# TYPE briqyard_machine_state gauge\n"));
        assert!(empty.contains("briqyard_machines_stopped{reason=\"exit\"} 0\n"));
        assert!(!empty.contains("briqyard_pool_bytes"), "no pool read yet");
        assert!(
            !empty.contains("briqyard_cgroup_leaves"),
            "no pass has read them"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_resident_memory_is_read() {
        let n = resident_bytes().unwrap();
        assert!(n > 1 << 20 && n < 1 << 40, "{n}");
    }
}
