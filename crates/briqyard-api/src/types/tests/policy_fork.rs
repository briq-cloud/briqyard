use super::*;

fn proof() -> PolicyForkProof {
    serde_json::from_value(serde_json::json!({
        "proof_format": 1, "policy_format": 1,
        "hosts": ["api.example.com", "b.example.org"],
        "source": {"namespace": "ns-parent", "team_id": "team_1", "briq_id": "bq_parent"},
        "target": {"namespace": "ns-child", "team_id": "team_1", "briq_id": "bq_child"}
    }))
    .unwrap()
}

#[test]
fn a_proof_is_the_canonical_policy_exactly() {
    proof().check().unwrap();
    let deny_all = PolicyForkProof {
        hosts: vec![],
        ..proof()
    };
    deny_all.check().unwrap();
    let bad: [fn(&mut PolicyForkProof); 9] = [
        |p| p.proof_format = 2,
        |p| p.policy_format = 0,
        |p| p.hosts[0] = "API.example.com".into(),
        |p| p.hosts.reverse(),
        |p| p.hosts[1] = p.hosts[0].clone(),
        |p| p.hosts[0] = "example".into(),
        |p| p.hosts[0] = "1.2.3.4".into(),
        |p| p.source.briq_id = String::new(),
        |p| p.target.team_id = "x".repeat(129),
    ];
    for (i, edit) in bad.into_iter().enumerate() {
        let mut p = proof();
        edit(&mut p);
        assert!(p.check().is_err(), "case {i}");
    }
    let mut many = proof();
    many.hosts = (0..101).map(|i| format!("h{i:03}.example.com")).collect();
    assert!(many.check().is_err());
}

#[test]
fn a_proof_with_an_unknown_field_is_refused() {
    let mut v = serde_json::to_value(proof()).unwrap();
    v["rules_hash"] = "sha256:00".into();
    assert!(serde_json::from_value::<PolicyForkProof>(v).is_err());
    let mut v = serde_json::to_value(proof()).unwrap();
    v["source"]["extra"] = 1.into();
    assert!(serde_json::from_value::<PolicyForkProof>(v).is_err());
}

#[test]
fn the_canonical_bytes_are_the_gateways() {
    let p = proof();
    assert_eq!(
        String::from_utf8(p.canonical(&p.target)).unwrap(),
        r#"{"policy_format":1,"namespace":"ns-child","team_id":"team_1","briq_id":"bq_child","hosts":["api.example.com","b.example.org"]}"#
    );
}
