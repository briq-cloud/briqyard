use super::super::drain::tests::{flow, with_reads};
use super::*;

#[tokio::test(start_paused = true)]
async fn same_address_replacement_gets_neither_old_samples_nor_a_partial_exact_zero() {
    let h = crate::machine::tests::harness("10.64.0.0/22", 4096).await;
    let old = h.add("m_old", state::RUNNING, 256);
    old.rec.lock().unwrap().egress_tag = Some(7);
    let config = EgressSignals {
        distinct_addresses: 1,
        sustain: 1,
        sample: 4,
        ..Default::default()
    };
    let period = Duration::from_secs(config.window_sec);
    let (deadline, mut first) = open_window(&h.m, period);
    let halfway = deadline - period / 2;
    let mut socket = with_reads([
        (Instant::now(), flow(7, 1)),
        (halfway, flow(7, 2)),
        (deadline, flow(8, 3)),
        (deadline + period / 2, flow(7, 4)),
        (deadline + period / 2, flow(8, 5)),
        (deadline + period, flow(8, 6)),
    ]);
    let (_, boundary) = tokio::join!(
        async {
            tokio::time::sleep_until(halfway).await;
            let old_ip = old.snapshot().ip;
            {
                let mut record = old.rec.lock().unwrap();
                record.state = state::STOPPED.into();
                record.egress_tag = None;
            }
            let replacement = h.add("m_new", state::RUNNING, 256);
            assert_eq!(replacement.snapshot().ip, old_ip);
            replacement.rec.lock().unwrap().egress_tag = Some(8);
        },
        socket.collect_window(deadline, |flow| first.insert(flow, &config), |_| {}),
    );
    let (next, mut second) = open_window(&h.m, period);
    assert_eq!(boundary.reading, SocketReading::Exact);
    assert_eq!(first.machines.len(), 1);
    assert_eq!(
        first.machines[&7].samples,
        ["203.0.113.1:443/tcp", "203.0.113.2:443/tcp"]
    );
    let mut observation = Observation::default();
    assert!(close_observation(
        &mut observation,
        &config,
        &records(&h.m),
        &first,
        boundary,
        &HashMap::new(),
        Instant::now(),
    )
    .is_empty());
    let replacement = &observation.machines["m_new"];
    assert_eq!(replacement.telemetry.destinations_address, None);
    assert_eq!(replacement.telemetry.destinations_port, None);

    tokio::time::advance(period * 3).await;
    let boundary = socket
        .collect_window(next, |flow| second.insert(flow, &config), |_| {})
        .await;
    let (after_late_cut, _) = open_window(&h.m, period);
    assert_eq!(after_late_cut, Instant::now() + period);
    assert_eq!(second.machines.len(), 1);
    let actions = close_observation(
        &mut observation,
        &config,
        &records(&h.m),
        &second,
        boundary,
        &HashMap::new(),
        Instant::now(),
    );
    let [Action::Raise {
        binding,
        kind: Kind::Addresses,
        data,
    }] = actions.as_slice()
    else {
        panic!("expected only the replacement's raise, got {actions:?}");
    };
    assert_eq!(binding.id, "m_new");
    assert_eq!(binding.tag, 8);
    assert_eq!(data["value"], json!(2.0));
    assert_eq!(
        data["sample"],
        json!(["203.0.113.5:443/tcp", "203.0.113.6:443/tcp"])
    );
    assert_eq!(observation.health.windows.values().sum::<u64>(), 2);
}
