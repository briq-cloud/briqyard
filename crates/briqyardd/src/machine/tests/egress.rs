use super::*;

#[tokio::test]
async fn tags_follow_start_restore_and_retirement() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let first = h.m.create_made(h.request("first")).await.unwrap();
    let second = h.m.create_made(h.request("second")).await.unwrap();
    assert_eq!(h.stored(&first.id).unwrap().egress_tag, Some(1));
    assert_eq!(h.stored(&second.id).unwrap().egress_tag, Some(2));
    h.m.stop(&first.id, Duration::from_secs(3), false, None)
        .await
        .unwrap();
    assert_eq!(h.stored(&first.id).unwrap().egress_tag, None);

    let adopted = h.add("m_adopted", state::RUNNING, 256);
    adopted.rec.lock().unwrap().ip = "10.64.1.99".into();
    h.m.restore_egress_tags().unwrap();
    assert_eq!(adopted.snapshot().egress_tag, Some(3));
    assert_eq!(h.stored("m_adopted").unwrap().egress_tag, Some(3));
    assert_eq!(h.stored(&second.id).unwrap().egress_tag, Some(2));

    *h.m.inner.egress_tags.lock().unwrap() = crate::machine::egress::Tags {
        high_water: crate::machine::egress::MAX_TAG,
    };
    let unmeasured = h.m.create_made(h.request("unmeasured")).await.unwrap();
    assert_eq!(unmeasured.state, state::RUNNING);
    assert_eq!(h.stored(&unmeasured.id).unwrap().egress_tag, None);
}

#[test]
fn only_unambiguous_running_bindings_are_restored() {
    let mut records = Vec::new();
    for (id, ip, tag) in [
        ("m_a", "10.64.1.2", 1),
        ("m_b", "10.64.1.3", 2),
        ("m_c", "10.64.1.2", 3),
        ("m_d", "10.64.1.4", 2),
        ("m_e", "not-an-address", 5),
        ("m_f", "10.64.1.6", 0x8000_0000),
        ("m_g", "10.64.1.7", 7),
    ] {
        let mut record = record();
        record.id = id.into();
        record.state = state::RUNNING.into();
        record.ip = ip.into();
        record.egress_tag = Some(tag);
        records.push(record);
    }
    assert_eq!(
        (crate::machine::network::startup_egress_tags(&records)),
        [("10.64.1.7".into(), 7)]
    );
    records[6].state = state::STOPPED.into();
    assert!(crate::machine::network::startup_egress_tags(&records).is_empty());
}
