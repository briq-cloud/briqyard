//! The families of the host's disks (ADR 0209). A source that was not read has its `read` at 0
//! and no figure it could not get: an absent sample, never a made-up healthy one.

use crate::host_health::{Snapshot, Source};
use briqyard_api::metrics::{family, label_value};

/// What a ZFS pool can be; one series each, so a change of state is a change of value.
const POOL_STATES: [&str; 7] = [
    "online",
    "degraded",
    "faulted",
    "offline",
    "removed",
    "unavail",
    "suspended",
];

pub(super) fn render(o: &mut String, h: &Snapshot) {
    if h.sources.is_empty() {
        return;
    }
    let read = h
        .sources
        .iter()
        .map(|(s, sample)| {
            (
                format!("source=\"{}\"", s.name()),
                u8::from(sample.read).to_string(),
            )
        })
        .collect();
    family(
        o,
        "briqyard_host_health_read",
        "gauge",
        "1 when the last read of a source of the host's disk health succeeded.",
        read,
    );
    let sample = |source: Source| h.sources.iter().find(|(s, _)| *s == source).map(|(_, v)| v);
    if let Some(md) = sample(Source::Md) {
        let each = |value: fn(&crate::host_health::Array) -> u64| {
            md.arrays
                .iter()
                .map(|a| {
                    (
                        format!("array=\"{}\"", label_value(&a.name)),
                        value(a).to_string(),
                    )
                })
                .collect::<Vec<_>>()
        };
        family(
            o,
            "briqyard_host_md_healthy",
            "gauge",
            "1 while an md array runs with every member in sync and none faulty.",
            each(|a| u64::from(a.healthy)),
        );
        family(
            o,
            "briqyard_host_md_missing_disks",
            "gauge",
            "Members an md array lacks to be whole.",
            each(|a| a.missing),
        );
        family(
            o,
            "briqyard_host_md_failed_disks",
            "gauge",
            "Members of an md array marked faulty.",
            each(|a| a.failed),
        );
    }
    if let Some(pool) = sample(Source::Zpool).and_then(|s| s.pool.as_ref()) {
        let mut states = POOL_STATES.to_vec();
        if !states.contains(&pool.state.as_str()) {
            states.push(&pool.state);
        }
        let samples = states
            .into_iter()
            .map(|state| {
                (
                    format!(
                        "pool=\"{}\",state=\"{}\"",
                        label_value(&pool.pool),
                        label_value(state)
                    ),
                    u8::from(state == pool.state).to_string(),
                )
            })
            .collect();
        family(
            o,
            "briqyard_host_zpool_state",
            "gauge",
            "1 for the state the pool is in.",
            samples,
        );
    }
    if let Some(root) = sample(Source::Root).and_then(|s| s.root) {
        family(
            o,
            "briqyard_host_root_bytes",
            "gauge",
            "The root filesystem: its size, what is used, and what is left to other users than root.",
            [("size", root.size), ("used", root.used), ("avail", root.avail)]
                .into_iter()
                .map(|(k, v)| (format!("kind=\"{k}\""), v.to_string()))
                .collect(),
        );
    }
    if let Some(nvme) = sample(Source::Nvme) {
        type Figure = (
            &'static str,
            &'static str,
            &'static str,
            fn(&crate::host_health::Drive) -> u128,
        );
        let figures: [Figure; 5] = [
            (
                "briqyard_host_nvme_percentage_used",
                "gauge",
                "The vendor's estimate of a drive's endurance used; it may pass 100.",
                |d| d.used_percent.into(),
            ),
            (
                "briqyard_host_nvme_available_spare_percent",
                "gauge",
                "Spare capacity a drive has left.",
                |d| d.spare_percent.into(),
            ),
            (
                "briqyard_host_nvme_spare_threshold_percent",
                "gauge",
                "The spare capacity under which the drive warns.",
                |d| d.spare_threshold_percent.into(),
            ),
            (
                "briqyard_host_nvme_critical_warning",
                "gauge",
                "The drive's critical warning bits; 0 when it reports none.",
                |d| d.critical_warning.into(),
            ),
            (
                "briqyard_host_nvme_media_errors_total",
                "counter",
                "Unrecovered data integrity errors over a drive's life.",
                |d| d.media_errors,
            ),
        ];
        for (name, kind, help, value) in figures {
            let samples = nvme
                .drives
                .iter()
                .map(|d| {
                    (
                        format!("device=\"{}\"", label_value(&d.device)),
                        value(d).to_string(),
                    )
                })
                .collect();
            family(o, name, kind, help, samples);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_health::{Array, Drive, PoolState, Root, Sample};
    use briqyard_api::metrics::check_exposition;

    fn text(sources: Vec<(Source, Sample)>) -> String {
        let mut out = String::new();
        render(&mut out, &Snapshot { sources });
        // Nothing at all is rendered before the first read.
        if !out.is_empty() {
            check_exposition(&out);
        }
        out
    }

    fn read() -> Sample {
        Sample {
            read: true,
            ..Default::default()
        }
    }

    #[test]
    fn a_degraded_host_with_a_full_root_disk() {
        let out = text(vec![
            (
                Source::Md,
                Sample {
                    arrays: vec![Array {
                        name: "md3".into(),
                        healthy: false,
                        missing: 1,
                        failed: 0,
                    }],
                    ..read()
                },
            ),
            (
                Source::Zpool,
                Sample {
                    pool: Some(PoolState {
                        pool: "byard".into(),
                        state: "degraded".into(),
                    }),
                    ..read()
                },
            ),
            (
                Source::Root,
                Sample {
                    root: Some(Root {
                        size: 100,
                        used: 95,
                        avail: 0,
                    }),
                    ..read()
                },
            ),
            (
                Source::Nvme,
                Sample {
                    drives: vec![Drive {
                        device: "nvme0".into(),
                        critical_warning: 0,
                        spare_percent: 100,
                        spare_threshold_percent: 10,
                        used_percent: 55,
                        media_errors: 2,
                    }],
                    ..read()
                },
            ),
        ]);
        for want in [
            r#"briqyard_host_health_read{source="md"} 1"#,
            r#"briqyard_host_md_healthy{array="md3"} 0"#,
            r#"briqyard_host_md_missing_disks{array="md3"} 1"#,
            r#"briqyard_host_zpool_state{pool="byard",state="online"} 0"#,
            r#"briqyard_host_zpool_state{pool="byard",state="degraded"} 1"#,
            r#"briqyard_host_root_bytes{kind="avail"} 0"#,
            r#"briqyard_host_nvme_percentage_used{device="nvme0"} 55"#,
            r#"briqyard_host_nvme_media_errors_total{device="nvme0"} 2"#,
        ] {
            assert!(out.lines().any(|l| l == want), "{want}\n{out}");
        }
    }

    #[test]
    fn an_unread_source_has_no_figure() {
        let out = text(Source::ALL.map(|s| (s, Sample::default())).to_vec());
        assert!(out.contains("briqyard_host_health_read{source=\"zpool\"} 0\n"));
        for absent in [
            "briqyard_host_md_healthy{",
            "briqyard_host_zpool_state",
            "briqyard_host_root_bytes",
            "briqyard_host_nvme_percentage_used{",
        ] {
            assert!(!out.contains(absent), "{absent}\n{out}");
        }
        assert_eq!(text(Vec::new()), "");
    }
}
