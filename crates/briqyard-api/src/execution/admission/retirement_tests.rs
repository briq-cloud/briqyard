use super::*;
use crate::execution::{
    channel::{InstallDelegation, Protect, ProtectionAck},
    ActiveOperationBinding, DiscoveryReceipt, Limits, Operation, PublicResource, PublicSeed,
    ResourceSet, Source,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

fn at(now: u64) -> Clock {
    Clock {
        now,
        uncertainty: 1,
    }
}

fn target(machine: &str) -> Target {
    Target {
        host: "host".into(),
        machine: machine.into(),
        namespace: "team".into(),
        run: format!("run-{machine}"),
        placement: "version-1".into(),
    }
}

/// About the size of a signed grant or allocation.
fn token(exp: u64) -> String {
    let pad = "x".repeat(2_000);
    let body = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp},"pad":"{pad}"}}"#));
    format!("header.{body}.signature")
}

fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

fn open(path: &Path) -> Journal {
    Journal::open(path, Role::Authority("region".into())).unwrap()
}

/// Each generation registers a new host instance, as a host restart does.
fn instance(generation: u64) -> String {
    format!("host-run-{generation}")
}

fn register(journal: &mut Journal, generation: u64, now: u64) {
    let instance = instance(generation);
    let record = HostRegistration {
        authority: "region".into(),
        epoch: journal.instance().into(),
        key_id: "key".into(),
        public_key: [1; 32],
        host_instance: instance.clone(),
        generation,
    };
    let id = format!("registration-{generation}");
    let payload = AuthorityPayload::Registration(record);
    journal
        .begin_authority_intent(&id, "host", &instance, payload.clone(), at(now))
        .unwrap();
    journal
        .acknowledge_authority_intent(&id, payload.expected_ack(&instance).unwrap(), at(now))
        .unwrap();
}

/// Discovery, ownership, protection, delegation and one operation, all at `now`, as a
/// regional installation does. The operation stops at dispatch unless `finish`.
fn install(journal: &mut Journal, generation: u64, i: u64, now: u64, finish: bool) {
    let clock = at(now);
    let registration = &format!("registration-{generation}");
    let instance = instance(generation);
    let installation = format!("install-{i}");
    let control = OwnershipControl {
        require_renewable: false,
        host_instance: instance.clone(),
        installation: installation.clone(),
        generation: 1,
        team: "team".into(),
        primary_id: "public-a".into(),
        seeds: vec![PublicSeed {
            id: "public-a".into(),
            machine: "a".into(),
            namespace: "team".into(),
            team: "team".into(),
            expected_version: Some(1),
        }],
        metadata_revision: "metadata-1".into(),
    };
    let receipt = DiscoveryReceipt {
        host_instance: instance.clone(),
        primary: target("a"),
        public_seeds: vec![target("a")],
        public_resources: vec![PublicResource {
            id: "public-a".into(),
            target: target("a"),
        }],
        resource_set: ResourceSet {
            revision: "revision-1".into(),
            resources: vec![target("a"), target("gateway")],
        },
    };
    let discovery = format!("discovery-{i}");
    journal
        .begin_discovery_intent(&discovery, "host", registration, control, clock)
        .unwrap();
    journal
        .acknowledge_discovery_intent(&discovery, receipt.clone(), clock)
        .unwrap();
    let owner = HostOwnership {
        installation: installation.clone(),
        generation: 1,
        team: "team".into(),
        subject: "public-a".into(),
        metadata_revision: "metadata-1".into(),
        primary: receipt.primary.clone(),
        public_seeds: receipt.public_seeds.clone(),
        public_resources: receipt.public_resources.clone(),
        resource_set: receipt.resource_set.clone(),
        host_instance: instance.clone(),
    };
    let ownership = format!("ownership-{i}");
    let payload = AuthorityPayload::Ownership(Box::new(owner.clone()));
    journal
        .begin_authority_intent(&ownership, "host", &instance, payload.clone(), clock)
        .unwrap();
    journal
        .acknowledge_authority_intent(&ownership, payload.expected_ack(&instance).unwrap(), clock)
        .unwrap();
    let protection = format!("protection-{i}");
    let request = Protect {
        installation: installation.clone(),
        generation: 1,
        admission: format!("idle-{i}"),
        expires_at_ms: (now + 50) * 1000,
    };
    journal
        .begin_protection_intent(&protection, "host", &ownership, request.clone(), clock)
        .unwrap();
    journal
        .acknowledge_protection_intent(
            &protection,
            ProtectionAck {
                admission: request.admission.clone(),
                expires_at_ms: request.expires_at_ms,
                resources: receipt.resource_set.resources.clone(),
                revision: receipt.resource_set.revision.clone(),
            },
            clock,
        )
        .unwrap();
    let grant = token(now + 40);
    let allocation = token(now + 45);
    let expected = HostDelegation {
        id: format!("grant-{i}"),
        version: 1,
        ownership: installation.clone(),
        ownership_generation: 1,
        grant_digest: digest(&grant),
        allocation_digests: vec![digest(&allocation)],
        principal: "principal".into(),
        expires_at: now + 40,
    };
    let delegation = format!("delegation-{i}");
    journal
        .begin_delegation_intent(
            &delegation,
            DelegationIntent {
                host: "host".into(),
                authority_epoch: journal.instance().into(),
                registration: registration.into(),
                ownership: ownership.clone(),
                protection: protection.clone(),
                trusted_source: Some(Source {
                    kind: "source".into(),
                    id: format!("source-{i}"),
                    expires_at: now + 50,
                }),
                projection: Some(Projection::new(b"projection".to_vec()).unwrap()),
                policy_revision: Some("policy".into()),
                request: InstallDelegation {
                    installation: installation.clone(),
                    generation: 1,
                    id: expected.id.clone(),
                    version: 1,
                    principal: "principal".into(),
                    grant,
                    allocations: vec![allocation],
                    protection_expires_at_ms: request.expires_at_ms,
                },
                expected: expected.clone(),
                acknowledgement: None,
                operation_policy: None,
                operation_policy_ack: None,
            },
            clock,
        )
        .unwrap();
    journal
        .acknowledge_delegation_intent(&delegation, expected.clone(), clock)
        .unwrap();
    let operation = format!("operation-{i}");
    let permit = Permit {
        v: 1,
        iss: "issuer".into(),
        aud: "audience".into(),
        iat: now - 1,
        nbf: now - 1,
        exp: now + 30,
        admission: operation.clone(),
        authority: "region".into(),
        authority_epoch: journal.instance().into(),
        grant_digest: expected.grant_digest.clone(),
        allocations: Vec::new(),
        target: owner.primary.clone(),
        operation: Operation::Exec,
        request_digest: "request".into(),
        metadata_revision: "metadata-1".into(),
        limits: Limits {
            execution_mode: None,
            max_duration_seconds: 20,
            max_input_bytes: 1024,
            output_mode: None,
            max_output_bytes: 4096,
        },
    };
    journal
        .begin_operation(
            OperationIntent {
                id: operation.clone(),
                delegation: delegation.clone(),
                authority_epoch: journal.instance().into(),
                host: "host".into(),
                host_instance: instance.clone(),
                request_digest: "request".into(),
                permit: permit.clone(),
                phase: OperationPhase::Intent,
                permit_digest: None,
                prepared: None,
                outcome_digest: None,
                unconfirmed: false,
            },
            clock,
        )
        .unwrap();
    // The authority's reserve needs a signed bundle; record its admission directly.
    Arc::make_mut(&mut journal.view.state).admissions.insert(
        operation.clone(),
        Admission {
            permit,
            status: Status::Reserved,
        },
    );
    journal
        .bind_operation_permit(&operation, "permit".into(), clock)
        .unwrap();
    journal
        .acknowledge_operation_prepare(
            &operation,
            PreparedAdmission {
                admission: operation.clone(),
                delegation: expected.id.clone(),
                grant_digest: expected.grant_digest.clone(),
                permit_digest: "permit".into(),
                request_digest: "request".into(),
                allocation_refs: Vec::new(),
                ownership: installation.clone(),
                ownership_generation: 1,
                host_instance: instance.clone(),
                expires_at: now + 30,
                dispatched: false,
            },
            clock,
        )
        .unwrap();
    journal.mark_operation_dispatch(&operation, clock).unwrap();
    if finish {
        finish_operation(journal, i, clock);
    }
}

fn finish_operation(journal: &mut Journal, i: u64, clock: Clock) {
    let operation = format!("operation-{i}");
    journal
        .record_operation_evidence(&operation, OperationPhase::Consumed, None, clock)
        .unwrap();
    journal
        .record_operation_evidence(
            &operation,
            OperationPhase::Finished,
            Some("outcome".into()),
            clock,
        )
        .unwrap();
}

/// Revocation of the grant and invalidation of the installation, both confirmed.
fn remove(journal: &mut Journal, generation: u64, i: u64, now: u64) {
    let instance = instance(generation);
    for (id, payload) in [
        (
            format!("revoke-{i}"),
            AuthorityPayload::Revoke {
                id: format!("grant-{i}"),
                version: 1,
            },
        ),
        (
            format!("invalidate-{i}"),
            AuthorityPayload::Invalidate {
                installation: format!("install-{i}"),
                generation: 2,
            },
        ),
    ] {
        journal
            .begin_authority_intent(&id, "host", &instance, payload, at(now))
            .unwrap();
        journal
            .confirm_authority_instance(&id, &instance, at(now))
            .unwrap();
    }
}

fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path.join("journal.json")).unwrap().len()
}

/// Installs and removes `cycles` installations `spacing` seconds apart, rolling the host
/// registration every `generation` cycles as a restart does. Returns the largest file.
fn run_cycles(
    path: &Path,
    journal: &mut Journal,
    cycles: u64,
    spacing: u64,
    generation: u64,
) -> u64 {
    let mut largest = 0;
    for i in 0..cycles {
        let now = 10_000 + i * spacing;
        let registration = i / generation + 1;
        if i % generation == 0 {
            register(journal, registration, now);
        }
        install(journal, registration, i, now, true);
        remove(journal, registration, i, now + 60);
        largest = largest.max(file_size(path));
    }
    largest
}

#[test]
fn install_and_revoke_cycles_stay_under_a_fixed_bound() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    let largest = run_cycles(&path, &mut journal, 1_000, RETENTION_SECONDS + 100, 10);
    assert!(largest <= 48 * 1024, "{largest} bytes");
    let state = &journal.state;
    assert!(state.operation_intents.len() <= 1);
    assert!(state.admissions.len() <= 1);
    assert!(state.delegation_intents.len() <= 1);
    assert!(state.protection_intents.len() <= 1);
    assert!(state.discovery_intents.len() <= 10);
    assert!(state.authority_intents.len() <= 31);
    assert!(state.authority_highwater.len() <= 21);
    assert!(state.uncertain_installations.is_empty());
}

#[test]
fn one_registration_generation_keeps_only_its_unanchored_residue() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    run_cycles(&path, &mut journal, 10, RETENTION_SECONDS + 100, 1_000);
    let before = file_size(&path);
    run_cycles_from(&path, &mut journal, 10, 40, RETENTION_SECONDS + 100);
    let per_installation = (file_size(&path) - before) / 30;
    // The confirmed revocation and invalidation and two fences per installation. Its
    // ownership and discovery went when the invalidation was confirmed (ADR 0178).
    eprintln!("residue {per_installation} bytes per installation");
    assert!(per_installation <= 1024, "{per_installation} bytes");
    let state = &journal.state;
    assert!(state.discovery_intents.len() <= 1);
    assert_eq!(
        state
            .authority_intents
            .values()
            .filter(|i| matches!(i.payload, AuthorityPayload::Ownership(_)))
            .count(),
        1
    );
    assert_eq!(state.delegation_intents.len(), 1);
    assert_eq!(state.operation_intents.len(), 1);
}

fn run_cycles_from(path: &Path, journal: &mut Journal, from: u64, to: u64, spacing: u64) {
    for i in from..to {
        let now = 10_000 + i * spacing;
        install(journal, 1, i, now, true);
        remove(journal, 1, i, now + 60);
    }
    file_size(path);
}

/// Clones installation 0 of `state` as installations 1..=count, all in its generation.
fn replicate(state: &State, count: u64) -> State {
    fn rename(value: &mut serde_json::Value, suffix: &str) {
        match value {
            serde_json::Value::String(s) if s.ends_with("-0") => {
                s.truncate(s.len() - 2);
                s.push_str(suffix);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| rename(v, suffix)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| rename(v, suffix)),
            _ => {}
        }
    }
    let mut json = serde_json::to_value(state).unwrap();
    for collection in [
        "operation_intents",
        "admissions",
        "delegation_intents",
        "protection_intents",
        "discovery_intents",
        "authority_intents",
        "authority_highwater",
    ] {
        let map = json[collection].as_object_mut().unwrap();
        let chain: Vec<_> = map
            .iter()
            .filter(|(key, _)| key.ends_with("-0"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        for k in 1..=count {
            let suffix = format!("-{k}");
            for (key, value) in &chain {
                let mut value = value.clone();
                rename(&mut value, &suffix);
                map.insert(format!("{}{suffix}", &key[..key.len() - 2]), value);
            }
        }
    }
    serde_json::from_value(json).unwrap()
}

#[test]
fn a_full_journal_recovers_at_its_first_registration_after_upgrade() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    remove(&mut journal, 1, 0, 10_060);
    // A runtime without retirement keeps every installation; fill it as staging was.
    let one = serde_json::to_vec(&replicate(&journal.state, 1))
        .unwrap()
        .len()
        - serde_json::to_vec(&*journal.state).unwrap().len();
    // Longer IDs make each copy a few bytes larger than the first.
    let count = (MAX_BYTES as usize - 256 * 1024) / (one + 128);
    let full = replicate(&journal.state, count as u64);
    journal.persist(full).unwrap();
    assert!(file_size(&path) > MAX_BYTES - 512 * 1024);
    drop(journal);

    let mut journal = open(&path);
    assert!(file_size(&path) > MAX_BYTES - 512 * 1024);
    assert!(journal
        .capacity_warning()
        .is_some_and(|percent| percent >= 96));
    let now = 20_000;
    register(&mut journal, 2, now);
    assert!(file_size(&path) < 16 * 1024, "{} bytes", file_size(&path));
    assert_eq!(journal.capacity_warning(), None);
    install(&mut journal, 2, 1_000_000, now, true);
    remove(&mut journal, 2, 1_000_000, now + 60);
    assert!(journal.state.discovery_intents.len() == 1);
}

#[test]
fn a_registration_during_a_live_dispatch_keeps_its_whole_chain() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, false);
    register(&mut journal, 2, 10_010);
    let state = &journal.state;
    assert!(state.operation_intents.contains_key("operation-0"));
    assert!(state.admissions.contains_key("operation-0"));
    assert!(state.delegation_intents.contains_key("delegation-0"));
    assert!(state.protection_intents.contains_key("protection-0"));
    assert!(state.authority_intents.contains_key("ownership-0"));
    assert!(state.authority_intents.contains_key("registration-1"));
    assert!(state.discovery_intents.contains_key("discovery-0"));
    assert!(state
        .authority_highwater
        .contains_key("ownership:install-0"));
    // The late host evidence of the in-flight dispatch still lands.
    finish_operation(&mut journal, 0, at(10_020));
    // Once the permit and the grant are past retention, the next write retires it all.
    install(&mut journal, 2, 1, 10_030 + RETENTION_SECONDS + 100, true);
    let state = &journal.state;
    for gone in ["ownership-0", "registration-1"] {
        assert!(!state.authority_intents.contains_key(gone), "{gone}");
    }
    assert!(!state.operation_intents.contains_key("operation-0"));
    assert!(!state.admissions.contains_key("operation-0"));
    assert!(!state.delegation_intents.contains_key("delegation-0"));
    assert!(!state.protection_intents.contains_key("protection-0"));
    assert!(!state.discovery_intents.contains_key("discovery-0"));
    assert!(!state
        .authority_highwater
        .contains_key("ownership:install-0"));
    assert!(state.authority_highwater.contains_key("registration:host"));
}

#[test]
fn an_idle_installation_keeps_its_ownership_until_the_next_registration() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    let later = 10_000 + RETENTION_SECONDS + 100;
    install(&mut journal, 1, 1, later, true);
    let state = &journal.state;
    assert!(!state.delegation_intents.contains_key("delegation-0"));
    assert!(!state.protection_intents.contains_key("protection-0"));
    assert!(!state.operation_intents.contains_key("operation-0"));
    assert!(state.authority_intents.contains_key("ownership-0"));
    assert!(state.discovery_intents.contains_key("discovery-0"));
    assert!(journal.authority_intent_ready("ownership-0").unwrap());
    // The briq wakes: a new protection on the retained ownership is accepted.
    let request = Protect {
        installation: "install-0".into(),
        generation: 1,
        admission: "idle-again".into(),
        expires_at_ms: (later + 50) * 1000,
    };
    assert!(journal
        .begin_protection_intent(
            "protection-again",
            "host",
            "ownership-0",
            request,
            at(later)
        )
        .unwrap());
    // A retired operation ID cannot be replayed: its delegation is gone and expired.
    let mut replay = journal.state.operation_intents["operation-1"].clone();
    replay.id = "operation-0".into();
    replay.permit.admission = "operation-0".into();
    replay.delegation = "delegation-0".into();
    replay.phase = OperationPhase::Intent;
    replay.permit_digest = None;
    replay.prepared = None;
    replay.outcome_digest = None;
    assert!(matches!(
        journal.begin_operation(replay, at(later)),
        Err(Error::Binding)
    ));
}

#[test]
fn a_pending_removal_stays_until_the_registration_moves_on() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    journal
        .begin_authority_intent(
            "revoke-0",
            "host",
            &instance(1),
            AuthorityPayload::Revoke {
                id: "grant-0".into(),
                version: 1,
            },
            at(10_010),
        )
        .unwrap();
    let later = 10_000 + RETENTION_SECONDS + 100;
    install(&mut journal, 1, 1, later, true);
    assert!(journal.state.authority_intents.contains_key("revoke-0"));
    assert!(journal
        .state
        .authority_highwater
        .contains_key("delegation:grant-0"));
    assert!(journal.delegation_revoked("grant-0").unwrap());
    register(&mut journal, 2, later + 10);
    assert!(!journal.state.authority_intents.contains_key("revoke-0"));
    assert!(!journal
        .state
        .authority_highwater
        .contains_key("delegation:grant-0"));
}

/// Invalidation of installation `i`, confirmed by the host unless `confirm` is false.
fn invalidate(journal: &mut Journal, generation: u64, i: u64, now: u64, confirm: bool) {
    let instance = instance(generation);
    let id = format!("invalidate-{i}");
    journal
        .begin_authority_intent(
            &id,
            "host",
            &instance,
            AuthorityPayload::Invalidate {
                installation: format!("install-{i}"),
                generation: 2,
            },
            at(now),
        )
        .unwrap();
    if confirm {
        journal
            .confirm_authority_instance(&id, &instance, at(now))
            .unwrap();
    }
}

#[test]
fn a_confirmed_invalidation_retires_the_ownership_and_discovery_inside_the_generation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    install(&mut journal, 1, 1, 10_000, true);
    invalidate(&mut journal, 1, 0, 10_060, true);
    let at_first = State::clone(&journal.state);
    // A delegation still names the ownership: the chain waits for its expiry.
    let (kept, _) = retire(&at_first, 10_100 * 1000);
    assert!(kept.authority_intents.contains_key("ownership-0"));
    assert!(kept.discovery_intents.contains_key("discovery-0"));
    let later = 10_000 + RETENTION_SECONDS + 100;
    install(&mut journal, 1, 2, later, true);
    let state = &journal.state;
    for gone in ["ownership-0", "discovery-0", "ownership-1", "discovery-1"] {
        let found = state.authority_intents.contains_key(gone)
            || state.discovery_intents.contains_key(gone);
        assert_eq!(found, gone.ends_with('1'), "{gone}");
    }
    assert!(state.authority_intents.contains_key("invalidate-0"));
    assert!(state
        .authority_highwater
        .contains_key("ownership:install-0"));
    assert!(state.authority_intents.contains_key("ownership-2"));
    assert!(!journal.authority_intent_ready("ownership-0").unwrap());
    assert!(journal.authority_intent_ready("ownership-2").unwrap());
    let AuthorityPayload::Ownership(mut owner) =
        state.authority_intents["ownership-2"].payload.clone()
    else {
        unreachable!()
    };
    owner.installation = "install-0".into();
    assert!(matches!(
        journal.begin_authority_intent(
            "ownership-again",
            "host",
            &instance(1),
            AuthorityPayload::Ownership(owner),
            at(later)
        ),
        Err(Error::Binding)
    ));
    assert!(journal.authority_intent("invalidate-0").unwrap().is_some());
    register(&mut journal, 2, later + 10);
    assert!(!journal.state.authority_intents.contains_key("invalidate-0"));
    assert!(!journal
        .state
        .authority_highwater
        .contains_key("ownership:install-0"));
}

fn rediscover(journal: &mut Journal, id: &str, generation: u64, now: u64) {
    let discovery = journal.state.discovery_intents["discovery-1"].clone();
    let mut control = discovery.control.clone();
    control.installation = "install-0".into();
    control.generation = generation;
    let clock = at(now);
    journal
        .begin_discovery_intent(id, "host", "registration-1", control, clock)
        .unwrap();
    journal
        .acknowledge_discovery_intent(id, discovery.receipt.clone().unwrap(), clock)
        .unwrap();
}

#[test]
fn a_retired_discovery_is_not_written_again_and_the_highwater_refuses_a_new_ownership() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    let replay = journal.state.discovery_intents["discovery-0"].clone();
    invalidate(&mut journal, 1, 0, 10_060, true);
    let later = 10_000 + RETENTION_SECONDS + 100;
    install(&mut journal, 1, 1, later, true);
    assert!(!journal.state.discovery_intents.contains_key("discovery-0"));
    let rows = journal.state.discovery_intents.len();
    assert!(matches!(
        journal.begin_discovery_intent(
            "discovery-0",
            "host",
            "registration-1",
            replay.control.clone(),
            at(later)
        ),
        Err(Error::Binding)
    ));
    assert_eq!(journal.state.discovery_intents.len(), rows);
    // A discovery of the generation the Invalidate fenced is allowed, and the highwater alone
    // refuses an ownership of it.
    rediscover(&mut journal, "discovery-again", 2, later + 1);
    let AuthorityPayload::Ownership(mut owner) = journal.state.authority_intents["ownership-1"]
        .payload
        .clone()
    else {
        unreachable!()
    };
    owner.installation = "install-0".into();
    owner.generation = 2;
    assert!(matches!(
        journal.begin_authority_intent(
            "ownership-again",
            "host",
            &instance(1),
            AuthorityPayload::Ownership(owner),
            at(later + 2)
        ),
        Err(Error::Binding)
    ));
}

#[test]
fn an_ownership_above_the_invalidated_generation_is_not_ended() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    install(&mut journal, 1, 1, 10_000, true);
    invalidate(&mut journal, 1, 0, 10_060, true);
    rediscover(&mut journal, "discovery-3", 3, 10_070);
    let AuthorityPayload::Ownership(mut owner) = journal.state.authority_intents["ownership-1"]
        .payload
        .clone()
    else {
        unreachable!()
    };
    owner.installation = "install-0".into();
    owner.generation = 3;
    let payload = AuthorityPayload::Ownership(owner);
    journal
        .begin_authority_intent(
            "ownership-3",
            "host",
            &instance(1),
            payload.clone(),
            at(10_080),
        )
        .unwrap();
    journal
        .acknowledge_authority_intent(
            "ownership-3",
            payload.expected_ack(&instance(1)).unwrap(),
            at(10_080),
        )
        .unwrap();
    install(&mut journal, 1, 2, 10_000 + RETENTION_SECONDS + 100, true);
    let state = &journal.state;
    assert!(!state.authority_intents.contains_key("ownership-0"));
    assert!(state.authority_intents.contains_key("ownership-3"));
    assert!(state.discovery_intents.contains_key("discovery-3"));
}

#[test]
fn a_pending_invalidation_retires_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    invalidate(&mut journal, 1, 0, 10_060, false);
    install(&mut journal, 1, 1, 10_000 + RETENTION_SECONDS + 100, true);
    let state = &journal.state;
    assert!(state.authority_intents.contains_key("ownership-0"));
    assert!(state.discovery_intents.contains_key("discovery-0"));
}

#[test]
fn a_discovery_of_a_later_generation_stays_with_an_ended_installation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    let discovery = journal.state.discovery_intents["discovery-0"].clone();
    let mut control = discovery.control.clone();
    control.generation = 2;
    let clock = at(10_050);
    journal
        .begin_discovery_intent("discovery-next", "host", "registration-1", control, clock)
        .unwrap();
    journal
        .acknowledge_discovery_intent("discovery-next", discovery.receipt.clone().unwrap(), clock)
        .unwrap();
    invalidate(&mut journal, 1, 0, 10_060, true);
    install(&mut journal, 1, 1, 10_000 + RETENTION_SECONDS + 100, true);
    let state = &journal.state;
    assert!(!state.discovery_intents.contains_key("discovery-0"));
    assert!(state.discovery_intents.contains_key("discovery-next"));
}

#[test]
fn an_invalidation_retires_the_same_in_place_and_by_copy() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    invalidate(&mut journal, 1, 0, 10_060, true);
    let state = State::clone(&journal.state);
    let later = (10_000 + RETENTION_SECONDS + 100) * 1000;
    let (copied, removed) = retire(&state, later);
    let mut in_place = state.clone();
    assert_eq!(retire_in_place(&mut in_place, later), removed);
    assert!(!copied.authority_intents.contains_key("ownership-0"));
    assert_eq!(
        serde_json::to_vec(&copied).unwrap(),
        serde_json::to_vec(&in_place).unwrap()
    );
}

#[test]
fn retirement_keeps_a_v1_state_that_reopens() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    run_cycles(&path, &mut journal, 25, RETENTION_SECONDS + 100, 10);
    let state = State::clone(&journal.state);
    let (again, removed) = retire(&state, 10_000 * 1000);
    assert_eq!(removed, 0);
    assert_eq!(
        serde_json::to_vec(&again).unwrap(),
        serde_json::to_vec(&state).unwrap()
    );
    drop(journal);
    let reopened = open(&path);
    assert_eq!(reopened.state.v, 1);
    assert_eq!(reopened.state.discovery_intents, state.discovery_intents);
}

#[test]
fn a_reserve_retires_exactly_as_the_state_it_extends() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    let next = State::clone(&journal.state);
    let mut reserve = next.clone();
    reserve.clock_floor = MAX_SAFE_INTEGER;
    reserve
        .uncertain_installations
        .insert("discovery:discovery-0".into());
    let later = (10_000 + RETENTION_SECONDS + 100) * 1000;
    let (retired, removed) = retire(&next, later);
    assert!(removed > 0);
    let mut expected = retired;
    expected.clock_floor = MAX_SAFE_INTEGER;
    expected
        .uncertain_installations
        .insert("discovery:discovery-0".into());
    assert_eq!(
        serde_json::to_vec(&retire(&reserve, later).0).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
}

#[test]
fn a_renewing_operation_keeps_its_chain_until_its_last_renewal_expires() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, false);
    let mut state = State::clone(&journal.state);
    let operation = state.operation_intents["operation-0"].clone();
    let AuthorityPayload::Ownership(owner) = state.authority_intents["ownership-0"].payload.clone()
    else {
        unreachable!()
    };
    let renewed_until = 10_000 + 5 * RETENTION_SECONDS;
    state.renewal_attempts.insert(
        "renewal-0".into(),
        RenewalAttempt {
            id: "renewal-0".into(),
            operation_id: operation.id.clone(),
            previous_sequence: 0,
            binding: ActiveOperationBinding {
                operation_id: operation.id.clone(),
                admission: operation.id.clone(),
                grant_digest: operation.permit.grant_digest.clone(),
                permit_digest: "permit".into(),
                request_digest: "request".into(),
                authority: "region".into(),
                authority_epoch: operation.authority_epoch.clone(),
                host_instance: instance(1),
                ownership: "install-0".into(),
                ownership_generation: 1,
                policy_revision: "policy".into(),
                delegation: "grant-0".into(),
                delegation_version: 1,
                principal: "principal".into(),
                source: Source {
                    kind: "source".into(),
                    id: "source-0".into(),
                    expires_at: 10_050,
                },
                team: "team".into(),
                subject: "public-a".into(),
                metadata_revision: "metadata-1".into(),
                target: owner.primary.clone(),
                resource_set: owner.resource_set.clone(),
                limits: operation.permit.limits.clone(),
                guest_timeout_ms: 60_000,
                started_at_ms: 10_000_000,
                operation_deadline_ms: renewed_until * 1000,
            },
            protection_intent: "protection-0".into(),
            protection_admission: "idle-0".into(),
            protection_expires_at_ms: renewed_until * 1000,
            continuation_digest: None,
        },
    );
    // Far past the permit, the grant and the first protection, but within the renewal.
    let (kept, _) = retire(&state, (renewed_until + RETENTION_SECONDS) * 1000 - 1);
    assert!(kept.operation_intents.contains_key("operation-0"));
    assert!(kept.renewal_attempts.contains_key("renewal-0"));
    assert!(kept.admissions.contains_key("operation-0"));
    assert!(kept.delegation_intents.contains_key("delegation-0"));
    assert!(kept.protection_intents.contains_key("protection-0"));
    let (retired, _) = retire(&state, (renewed_until + RETENTION_SECONDS) * 1000);
    assert!(retired.operation_intents.is_empty());
    assert!(retired.renewal_attempts.is_empty());
    assert!(retired.admissions.is_empty());
    assert!(retired.delegation_intents.is_empty());
    assert!(retired.protection_intents.is_empty());
}

#[test]
fn a_removal_sent_in_a_new_epoch_waits_for_its_registration() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    drop(journal);
    let mut journal = open(&path);
    let later = 10_000 + RETENTION_SECONDS + 100;
    journal
        .begin_authority_intent(
            "revoke-new",
            "host",
            &instance(2),
            AuthorityPayload::Revoke {
                id: "grant-new".into(),
                version: 1,
            },
            at(later),
        )
        .unwrap();
    // Before this epoch's registration, the new revocation is not placed before it.
    let (kept, _) = retire(&journal.state, later * 1000);
    assert!(kept.authority_intents.contains_key("revoke-new"));
    // A registration of this epoch at the revocation's host instance keeps it current.
    register(&mut journal, 2, later + 10);
    assert!(journal.state.authority_intents.contains_key("revoke-new"));
    assert!(!journal
        .state
        .authority_intents
        .contains_key("registration-1"));
}

#[test]
fn the_newest_version_stays_while_an_older_one_is_retained() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, false);
    let later = 10_000 + 5 * RETENTION_SECONDS;
    let state = Arc::make_mut(&mut journal.view.state);
    // Version 2 of the same delegation expired; version 1 is held by a live operation.
    let mut newer = state.delegation_intents["delegation-0"].clone();
    newer.request.version = 2;
    newer.expected.version = 2;
    newer.expected.grant_digest = "newer-grant".into();
    state
        .delegation_intents
        .insert("delegation-0-v2".into(), newer);
    state
        .operation_intents
        .get_mut("operation-0")
        .unwrap()
        .permit
        .exp = later;
    assert!(!journal.delegation_intent_ready("delegation-0").unwrap());
    let (retired, _) = retire(&journal.state, later * 1000);
    assert!(retired.delegation_intents.contains_key("delegation-0"));
    assert!(retired.delegation_intents.contains_key("delegation-0-v2"));
    Arc::make_mut(&mut journal.view.state).clone_from(&retired);
    assert!(!journal.delegation_intent_ready("delegation-0").unwrap());
}

#[test]
fn a_legacy_ownership_retires_once_its_host_registered_again() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    register(&mut journal, 1, 10_000);
    install(&mut journal, 1, 0, 10_000, true);
    Arc::make_mut(&mut journal.view.state)
        .authority_intents
        .get_mut("ownership-0")
        .unwrap()
        .registration_dependency = None;
    let later = 10_000 + RETENTION_SECONDS + 100;
    let (kept, _) = retire(&journal.state, later * 1000);
    assert!(kept.authority_intents.contains_key("ownership-0"));
    register(&mut journal, 2, later);
    assert!(!journal.state.authority_intents.contains_key("ownership-0"));
}

fn open_as(path: &Path, commit_path: CommitPath) -> Journal {
    let mut journal =
        Journal::open_on(path, Role::Authority("region".into()), commit_path).unwrap();
    Arc::make_mut(&mut journal.view.state).instance = "fixed-instance".into();
    journal.persist(State::clone(&journal.state)).unwrap();
    journal
}

/// The journal file after every step of installs and removals that retire records.
fn files_after_cycles(commit_path: CommitPath) -> (Vec<Vec<u8>>, u64) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open_as(&path, commit_path);
    let mut files = Vec::new();
    for i in 0..6 {
        let now = 10_000 + i * (RETENTION_SECONDS + 100);
        if i % 2 == 0 {
            register(&mut journal, i / 2 + 1, now);
            files.push(std::fs::read(path.join("journal.json")).unwrap());
        }
        install(&mut journal, i / 2 + 1, i, now, i % 3 != 0);
        files.push(std::fs::read(path.join("journal.json")).unwrap());
        remove(&mut journal, i / 2 + 1, i, now + 60);
        files.push(std::fs::read(path.join("journal.json")).unwrap());
    }
    (files, journal.commit_stats().count)
}

#[test]
fn both_commit_paths_write_the_same_authority_journal() {
    let (lean, lean_commits) = files_after_cycles(CommitPath::Lean);
    let (legacy, legacy_commits) = files_after_cycles(CommitPath::Legacy);
    assert_eq!(lean_commits, legacy_commits);
    assert_eq!(lean.len(), legacy.len());
    for (step, (a, b)) in lean.iter().zip(&legacy).enumerate() {
        assert!(a == b, "journal.json differs at step {step}");
    }
    assert!(
        lean.windows(2).any(|w| w[0].len() > w[1].len()),
        "the sequence never retires anything"
    );
}

#[test]
fn retiring_in_place_removes_what_the_copying_retirement_removes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("authority");
    let mut journal = open(&path);
    run_cycles(&path, &mut journal, 8, RETENTION_SECONDS / 2, 4);
    let state = State::clone(&journal.state);
    for later in [10_000, 20_000, 30_000, 60_000, 90_000] {
        let (copied, removed) = retire(&state, later * 1000);
        let mut in_place = state.clone();
        assert_eq!(retire_in_place(&mut in_place, later * 1000), removed);
        if later >= 60_000 {
            assert!(removed > 0, "nothing retired at {later}");
        }
        assert_eq!(
            serde_json::to_vec(&copied).unwrap(),
            serde_json::to_vec(&in_place).unwrap()
        );
    }
}

#[test]
fn every_durability_boundary_poisons_the_writer_through_both_commits_on_both_paths() {
    for path in [CommitPath::Lean, CommitPath::Legacy] {
        for stage in ["create", "write", "file_fsync", "rename", "directory_fsync"] {
            for installing in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let file = directory.path().join("authority/journal.json");
                let mut journal = open_as(&directory.path().join("authority"), path);
                register(&mut journal, 1, 10_000);
                let before = std::fs::read(&file).unwrap();
                let mut next = State::clone(&journal.state);
                next.clock_floor = 10_010;
                journal.fail_at = Some(stage);
                let refused = if installing {
                    let reserve = next.clone();
                    journal.commit_install(next, at(10_010), reserve)
                } else {
                    journal.commit(next, Some(at(10_010)))
                };
                assert!(
                    matches!(refused, Err(Error::Persistence)),
                    "{path:?} {stage} installing {installing}"
                );
                assert!(matches!(journal.owned(), Err(Error::Persistence)));
                let stored = std::fs::read(&file).unwrap();
                if stage == "directory_fsync" {
                    assert_ne!(stored, before, "the rename was lost");
                } else {
                    assert_eq!(stored, before, "{stage} replaced the journal");
                }
            }
        }
    }
}

fn serialisations() -> usize {
    compaction::SERIALISATIONS.with(std::cell::Cell::get)
}

#[test]
fn a_journal_follows_its_commit_path_from_its_first_write() {
    for (path, opening, commit) in [(CommitPath::Lean, 2, 1), (CommitPath::Legacy, 3, 4)] {
        let directory = tempfile::tempdir().unwrap();
        let before = serialisations();
        let mut journal = open_as_raw(&directory.path().join("authority"), path);
        assert_eq!(journal.commit_path, path);
        assert_eq!(serialisations() - before, opening, "{path:?} opening");
        let before = serialisations();
        let mut next = State::clone(&journal.state);
        next.clock_floor = 10_010;
        journal.commit(next, Some(at(10_010))).unwrap();
        assert_eq!(serialisations() - before, commit, "{path:?} commit");
    }
}

fn open_as_raw(path: &Path, commit_path: CommitPath) -> Journal {
    Journal::open_on(path, Role::Authority("region".into()), commit_path).unwrap()
}

#[test]
fn a_journal_opened_without_a_path_follows_the_process_selection() {
    let directory = tempfile::tempdir().unwrap();
    let journal = open(&directory.path().join("authority"));
    assert_eq!(journal.commit_path, CommitPath::selected());
    assert_eq!(
        CommitPath::selected(),
        CommitPath::from_env().unwrap_or_default()
    );
}
