use super::*;
use crate::machine::tests::{harness_config, Harness};

async fn source() -> (Harness, Arc<Entry>, String, CloneArtifact) {
    let h = harness_config(|cfg| {
        use sha2::Digest;
        cfg.network.range = "10.64.0.0/22".into();
        cfg.capacity.memory_mb = 4096;
        cfg.jailer = "/mock/jailer".into();
        cfg.templates.enabled = true;
        cfg.templates.init_ready_init_sha256 = hex::encode(sha2::Sha256::digest(b"init"));
    })
    .await;
    let e = h.add("m_template", state::CREATED, 256);
    e.rec.lock().unwrap().volume = None;
    h.disks(&e).await;
    let snapshot =
        h.m.snapshot("m_template", api::SnapshotRequest::default())
            .await
            .unwrap();
    let files =
        h.m.artifact_files("m_template", &snapshot.id, "g_one")
            .unwrap();
    std::fs::create_dir_all(files[0].parent().unwrap()).unwrap();
    for (path, bytes) in files
        .iter()
        .zip([b"state".as_slice(), b"memory marker".as_slice()])
    {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let r = e.snapshot();
    let a = CloneArtifact {
        schema: 1,
        generation: "g_one".into(),
        profile: guest::INIT_READY_V1.into(),
        ram_marker: "0123456789abcdef0123456789abcdef".into(),
        namespace: r.namespace.clone(),
        source_host: "h_test".into(),
        init_sha256: h.m.inner.images.init_sha256().into(),
        init_protocol: 1,
        cpu_fingerprint: "test_cpu".into(),
        boot_identity: h.m.inner.vmm.boot_identity(false).unwrap(),
        recipe: CloneRecipe {
            image: ALPINE.into(),
            image_digest: ALPINE.split('@').nth(1).unwrap().into(),
            image_config_digest: ALPINE_CONFIG_DIGEST.into(),
            image_key: r.image_key.clone(),
            size: r.size,
            root_disk_gb: h.m.inner.cfg.root_disk_gb,
            config: guest::Config {
                template_profile: Some(guest::INIT_READY_V1.into()),
                ..Default::default()
            },
        },
        state: fingerprint(&files[0]).unwrap(),
        memory: fingerprint(&files[1]).unwrap(),
    };
    {
        let mut r = e.rec.lock().unwrap();
        let s = r
            .snapshots
            .iter_mut()
            .find(|s| s.id == snapshot.id)
            .unwrap();
        s.memory = Some("memory-spec".into());
        s.clone_artifact = Some(a.clone());
    }
    h.m.inner
        .store
        .put_durable("machines", &r.id, &e.snapshot())
        .unwrap();
    (h, e, snapshot.id, a)
}

#[tokio::test]
async fn a_clone_read_during_the_pass_verifies_its_template_without_waiting_for_the_pass() {
    let (h, e, snapshot, _) = source().await;
    let namespace = e.snapshot().namespace;
    let (release, held) = std::sync::mpsc::channel();
    *h.m.inner.template_verification_hold.lock().unwrap() = Some(held);
    let verifying = h.m.verify_clone_artifacts_in_background();
    assert!(!verifying.is_finished());
    assert!(h.m.inner.template_verification.load(Relaxed));
    h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
        .await
        .unwrap();
    assert!(!verifying.is_finished());
    assert!(h.m.inner.template_verification.load(Relaxed));
    assert_eq!(h.m.inner.verified_templates.lock().unwrap().len(), 1);
    drop(release);
    verifying.await.unwrap();
    assert!(!h.m.inner.template_verification.load(Relaxed));
    assert_eq!(h.m.inner.template_hashes.load(Relaxed), 1);
}

#[tokio::test]
async fn concurrent_clone_reads_and_the_pass_hash_a_template_once() {
    let (h, _, snapshot, _) = source().await;
    let (release, held) = std::sync::mpsc::channel();
    *h.m.inner.template_verification_hold.lock().unwrap() = Some(held);
    let verifying = h.m.verify_clone_artifacts_in_background();
    let (first, second, third) = tokio::join!(
        h.m.verify_template_now("m_template", &snapshot),
        h.m.verify_template_now("m_template", &snapshot),
        h.m.verify_template_now("m_template", &snapshot),
    );
    first.unwrap();
    second.unwrap();
    third.unwrap();
    drop(release);
    verifying.await.unwrap();
    assert_eq!(h.m.inner.template_hashes.load(Relaxed), 1);
}

#[tokio::test]
async fn a_corrupt_template_is_refused_during_and_after_the_pass() {
    let (h, e, snapshot, _) = source().await;
    let namespace = e.snapshot().namespace;
    let files =
        h.m.artifact_files("m_template", &snapshot, "g_one")
            .unwrap();
    std::fs::set_permissions(&files[1], std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&files[1], b"memory marker!").unwrap();
    let (release, held) = std::sync::mpsc::channel();
    *h.m.inner.template_verification_hold.lock().unwrap() = Some(held);
    let verifying = h.m.verify_clone_artifacts_in_background();
    assert!(matches!(
        h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
            .await,
        Err(MError::Invalid(_))
    ));
    assert!(h.m.clone_readers().unwrap().is_empty());
    drop(release);
    verifying.await.unwrap();
    assert!(matches!(
        h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
            .await,
        Err(MError::Invalid(_))
    ));
}

#[tokio::test]
async fn a_reader_that_arrives_after_the_hashing_finished_does_not_hash_again() {
    let (h, _, snapshot, a) = source().await;
    let key = (
        "m_template".to_string(),
        snapshot.clone(),
        "g_one".to_string(),
    );
    let flight = TemplateFlight::default();
    h.m.inner
        .template_flights
        .lock()
        .unwrap()
        .insert(key.clone(), flight.clone());
    let hashing = flight.lock().unwrap();
    let manager = h.m.clone();
    let reader = std::thread::spawn(move || manager.verify_template(key, &a));
    while Arc::strong_count(&flight) < 3 {
        std::thread::yield_now();
    }
    h.m.inner.verified_templates.lock().unwrap().insert((
        "m_template".into(),
        snapshot,
        "g_one".into(),
    ));
    drop(hashing);
    reader.join().unwrap().unwrap();
    assert_eq!(h.m.inner.template_hashes.load(Relaxed), 0);
}

#[tokio::test]
async fn a_named_fork_is_verified_before_the_create_takes_admission_or_a_ticket() {
    let (h, builder) = reviewed_builder().await;
    let snapshot =
        h.m.snapshot(
            &builder.id,
            api::SnapshotRequest {
                consistency: None,
                name: Some("ready".into()),
                memory: true,
                template: true,
            },
        )
        .await
        .unwrap();
    let files =
        h.m.artifact_files(
            &builder.id,
            &snapshot.id,
            &snapshot.clone_generation.clone().unwrap(),
        )
        .unwrap();
    std::fs::set_permissions(&files[1], std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&files[1], b"not the sealed memory").unwrap();
    h.m.inner.verified_templates.lock().unwrap().clear();
    h.m.inner.template_verification.store(true, Relaxed);
    let request = api::CreateMachineRequest {
        namespace: "t1".into(),
        name: "clone".into(),
        fork: Some(api::ForkSpec {
            policy_proof: None,
            consistency: None,
            machine_id: builder.id.clone(),
            copy: String::new(),
            snapshot: Some("ready".into()),
        }),
        ..Default::default()
    };
    assert!(matches!(
        h.m.create_made(request).await,
        Err(MError::Invalid(_))
    ));
    assert_eq!(h.m.inner.template_hashes.load(Relaxed), 1);
    let mut fence = h.m.inner.execution_fence.lock().unwrap();
    let retained = fence.last_observed_ms();
    assert!(fence
        .snapshot(&h.m.inner.store, &["t1".into()], retained)
        .is_ok());
}

#[tokio::test]
async fn a_pass_in_progress_ends_when_the_process_stops_and_leaves_templates_unverified() {
    let (h, e, snapshot, a) = source().await;
    let (release, held) = std::sync::mpsc::channel();
    *h.m.inner.template_verification_hold.lock().unwrap() = Some(held);
    let verifying = h.m.verify_clone_artifacts_in_background();
    h.m.stop_template_verification();
    drop(release);
    tokio::time::timeout(Duration::from_secs(5), verifying)
        .await
        .expect("the pass ends once the process stops")
        .unwrap();
    assert!(h.m.inner.template_verification.load(Relaxed));
    assert!(h.m.inner.verified_templates.lock().unwrap().is_empty());
    assert!(matches!(
        h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &e.snapshot().namespace)
            .await,
        Err(MError::Conflict(_))
    ));
    let files =
        h.m.artifact_files("m_template", &snapshot, "g_one")
            .unwrap();
    assert!(fingerprint_until(&files[1], &AtomicBool::new(true)).is_err());
    assert_eq!(
        fingerprint_until(&files[1], &AtomicBool::new(false)).unwrap(),
        a.memory
    );
}

#[tokio::test]
async fn exact_shared_inode_and_durable_reader_fence_deletion_until_confirmed_exit() {
    let (h, e, snapshot, a) = source().await;
    let namespace = e.snapshot().namespace;
    assert!(h
        .m
        .reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
        .await
        .is_err());
    h.m.verify_clone_artifacts();
    let (_, files) =
        h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
            .await
            .unwrap();
    // Staging is a hard link to the exact immutable inode; no owner/mode mutation or copy.
    let backing = h.m.inner.cfg.run_dir().join("m_clone");
    std::fs::create_dir_all(&backing).unwrap();
    std::fs::hard_link(&files[1], backing.join("mem")).unwrap();
    assert_eq!(
        std::fs::metadata(backing.join("mem")).unwrap().ino(),
        a.memory.inode
    );
    let durable: CloneReader = h.m.inner.store.get(READERS, "m_clone").unwrap().unwrap();
    assert_eq!(durable.generation, "g_one");
    assert_eq!(durable.stage, CloneStage::Reserved);
    // Same destination retry does not create another read reference.
    h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
        .await
        .unwrap();
    assert_eq!(h.m.clone_readers().unwrap().len(), 1);
    assert!(matches!(
        h.m.delete_snapshot("m_template", &snapshot).await,
        Err(MError::Conflict(_))
    ));
    assert!(matches!(
        h.m.destroy("m_template", None).await,
        Err(MError::Conflict(_))
    ));
    assert!(matches!(
        h.m.restore_snapshot("m_template", &snapshot, None).await,
        Err(MError::Conflict(_))
    ));
    let (tx, exited) = tokio::sync::watch::channel(false);
    assert!(h.m.release_clone_reader("m_clone", &exited).is_err());
    drop(tx); // Closed channel is still not exit evidence.
    assert!(h.m.release_clone_reader("m_clone", &exited).is_err());
    let (_, exited) = tokio::sync::watch::channel(true);
    std::fs::remove_dir_all(backing).unwrap();
    h.m.release_clone_reader("m_clone", &exited).unwrap();
    h.m.delete_snapshot("m_template", &snapshot).await.unwrap();
}

/// A reboot mounts the dataset under another device number: the seed must stay usable.
#[tokio::test]
async fn a_new_device_number_keeps_the_template_and_other_changes_do_not() {
    let (h, e, snapshot, a) = source().await;
    let rewrite = |change: &dyn Fn(&mut CloneArtifact)| {
        let mut r = e.rec.lock().unwrap();
        let s = r.snapshots.iter_mut().find(|s| s.id == snapshot).unwrap();
        let mut artifact = a.clone();
        change(&mut artifact);
        s.clone_artifact = Some(artifact);
    };
    let verified = || {
        h.m.inner.verified_templates.lock().unwrap().clear();
        h.m.verify_clone_artifacts();
        !h.m.inner.verified_templates.lock().unwrap().is_empty()
    };
    let moved = |file: &ArtifactFile| ArtifactFile {
        device: file.device + 1,
        ..file.clone()
    };

    rewrite(&|x| {
        x.state = moved(&a.state);
        x.memory = moved(&a.memory);
    });
    assert!(verified());
    let files =
        h.m.artifact_files("m_template", &snapshot, "g_one")
            .unwrap();
    check_inode(&files[0], &moved(&a.state)).unwrap();
    check_inode(&files[1], &moved(&a.memory)).unwrap();
    let namespace = e.snapshot().namespace;
    h.m.reserve_named_clone("m_template", &snapshot, "m_clone", &namespace)
        .await
        .unwrap();

    let other_inode = ArtifactFile {
        inode: a.memory.inode + 1,
        ..a.memory.clone()
    };
    assert!(check_inode(&files[1], &other_inode).is_err());
    rewrite(&|x| x.memory = other_inode.clone());
    assert!(!verified());
    rewrite(&|x| {
        x.memory = ArtifactFile {
            sha256: "0".repeat(64),
            ..a.memory.clone()
        }
    });
    assert!(!verified());
    rewrite(&|x| {
        x.memory = ArtifactFile {
            bytes: a.memory.bytes + 1,
            ..a.memory.clone()
        }
    });
    assert!(!verified());
}

#[tokio::test]
async fn changed_inode_and_foreign_namespace_are_refused_without_new_reference() {
    let (h, e, snapshot, _) = source().await;
    h.m.verify_clone_artifacts();
    assert!(h
        .m
        .reserve_named_clone("m_template", &snapshot, "m_foreign", "foreign")
        .await
        .is_err());
    let files =
        h.m.artifact_files("m_template", &snapshot, "g_one")
            .unwrap();
    let replacement = files[1].with_extension("new");
    std::fs::write(&replacement, b"memory marker").unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::rename(replacement, &files[1]).unwrap();
    assert!(h
        .m
        .reserve_named_clone("m_template", &snapshot, "m_clone", &e.snapshot().namespace)
        .await
        .is_err());
    assert!(h.m.clone_readers().unwrap().is_empty());
}

#[tokio::test]
async fn recovery_retains_recordless_destinations_and_corrupt_references_block_cleanup() {
    let (h, e, snapshot, _) = source().await;
    h.m.verify_clone_artifacts();
    h.m.reserve_named_clone(
        "m_template",
        &snapshot,
        "m_missing",
        &e.snapshot().namespace,
    )
    .await
    .unwrap();
    let run = h.m.inner.cfg.run_dir().join("m_missing");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(run.join("backing"), b"retain").unwrap();
    h.m.sweep_orphans().await.unwrap();
    assert!(run.join("backing").exists());
    std::fs::write(
        h.m.inner.store.dir(READERS).join("m_bad.json"),
        b"incomplete",
    )
    .unwrap();
    assert!(h.m.check_clone_readers("m_other", None).is_err());
    assert!(h.m.sweep_orphans().await.is_err());
}

async fn reviewed_builder() -> (Harness, api::Machine) {
    reviewed_builder_with_warm(false).await
}

async fn reviewed_builder_with_warm(warm: bool) -> (Harness, api::Machine) {
    use crate::machine::tests::harness_config;
    use sha2::Digest;
    let h = harness_config(|cfg| {
        cfg.network.range = "10.64.0.0/22".into();
        cfg.capacity.memory_mb = 4096;
        cfg.jailer = "/mock/jailer".into();
        cfg.templates.enabled = true;
        cfg.templates.warm_pools = warm;
        cfg.capacity.vcpus = 8;
        cfg.templates.init_ready_init_sha256 = hex::encode(sha2::Sha256::digest(b"init"));
    })
    .await;
    h.namespace("t1");
    let config = ImageConfig {
        cmd: vec!["/bin/sh".into()],
        workdir: "/".into(),
        env: builder_config().env,
        ..Default::default()
    };
    h.m.inner
        .images
        .seed_with_config_digest(ALPINE, config, ALPINE_CONFIG_DIGEST)
        .await
        .unwrap();
    let mut req = h.request("template");
    req.image = ALPINE.into();
    req.sleep = "never".into();
    req.template_build = Some(guest::INIT_READY_V1.into());
    let machine = h.m.create_made(req).await.unwrap();
    (h, machine)
}

#[tokio::test]
async fn reviewed_builder_seals_and_named_clone_crosses_identity_before_network_and_work() {
    let (h, builder) = reviewed_builder().await;
    assert_eq!(builder.state, state::RUNNING);
    assert!(!builder.ready);
    assert!(h
        .m
        .exec(
            &builder.id,
            api::ExecRequest {
                cmd: vec!["/bin/true".into()],
                ..Default::default()
            }
        )
        .await
        .is_err());
    assert!(h
        .m
        .update(&builder.id, api::UpdateMachineRequest::default(), None)
        .await
        .is_err());
    assert!(h.m.start(&builder.id, None).await.is_err());
    assert!(h
        .m
        .snapshot(
            &builder.id,
            api::SnapshotRequest {
                memory: true,
                ..Default::default()
            }
        )
        .await
        .is_err());
    let snapshot =
        h.m.snapshot(
            &builder.id,
            api::SnapshotRequest {
                consistency: None,
                name: Some("ready".into()),
                memory: true,
                template: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        snapshot.clone_profile.as_deref(),
        Some(guest::INIT_READY_V1)
    );
    let mut req = api::CreateMachineRequest {
        namespace: "t1".into(),
        name: "clone".into(),
        fork: Some(api::ForkSpec {
            policy_proof: None,
            consistency: None,
            machine_id: builder.id.clone(),
            copy: String::new(),
            snapshot: Some("ready".into()),
        }),
        ..Default::default()
    };
    req.env.insert("SECRET".into(), "forbidden".into());
    assert!(h.m.create_made(req.clone()).await.is_err());
    req.env.clear();
    h.host_calls();
    let clone = h.m.create_made(req).await.unwrap();
    assert_eq!(clone.state, state::RUNNING);
    let origin = clone.memory_origin.unwrap();
    assert_eq!(origin.stage, "active");
    assert_eq!(origin.snapshot, snapshot.id);
    assert_eq!(origin.identity.unwrap().ip, format!("{}/24", clone.ip));
    assert_eq!(h.m.usage().0.memory_mb, 1024);
    let calls = h.host_calls();
    let configured = calls
        .iter()
        .position(|s| s.starts_with("clone_configure_v1"))
        .unwrap();
    let network = calls
        .iter()
        .position(|s| s.starts_with("activate_quarantined"))
        .unwrap();
    let activated = calls
        .iter()
        .position(|s| s.starts_with("clone_activate_v1"))
        .unwrap();
    assert!(configured < network && network < activated, "{calls:?}");
    assert!(matches!(
        h.m.delete_snapshot(&builder.id, &snapshot.id).await,
        Err(MError::Conflict(_))
    ));
    h.m.destroy(&clone.id, None).await.unwrap();
    assert!(h.m.clone_readers().unwrap().is_empty());
    h.m.delete_snapshot(&builder.id, &snapshot.id)
        .await
        .unwrap();
}

#[tokio::test]
async fn clone_never_boots_cold_when_backing_disappears_after_reservation() {
    let (h, builder) = reviewed_builder().await;
    let snapshot =
        h.m.snapshot(
            &builder.id,
            api::SnapshotRequest {
                memory: true,
                template: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let req = api::CreateMachineRequest {
        namespace: "t1".into(),
        name: "broken".into(),
        fork: Some(api::ForkSpec {
            policy_proof: None,
            consistency: None,
            machine_id: builder.id,
            copy: String::new(),
            snapshot: Some(snapshot.id.clone()),
        }),
        ..Default::default()
    };
    let (e, how) = h.m.record(req, None).await.unwrap();
    let origin = e.snapshot().clone_origin.unwrap();
    let files =
        h.m.artifact_files(
            &origin.source_machine,
            &origin.snapshot,
            &origin.artifact.generation,
        )
        .unwrap();
    std::fs::remove_file(&files[1]).unwrap();
    h.host_calls();
    let scope = h.m.inner.zfs.io_scope().unwrap();
    assert!(h.m.make_admitted(scope, &e, how).await.is_err());
    assert!(!h.host_calls().iter().any(|s| s.starts_with("boot ")));
    assert_eq!(e.snapshot().state, state::ERROR);
}

#[tokio::test]
async fn actual_guest_init_digest_mismatch_refuses_seal_before_snapshot() {
    let (h, builder) = reviewed_builder().await;
    h.report_guest_init_digest(&builder.id, &"0".repeat(64));
    h.host_calls();
    let error =
        h.m.snapshot(
            &builder.id,
            api::SnapshotRequest {
                memory: true,
                template: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("actual guest init executable"));
    assert!(!h.host_calls().iter().any(|s| s.starts_with("snapshot ")));
}

#[tokio::test]
async fn rollout_availability_requires_enable_and_exact_binding_and_reports_only_init_ready() {
    let off = harness_config(|_| {}).await;
    assert!(off.m.named_memory_profiles().is_empty());
    let wrong = harness_config(|cfg| {
        cfg.templates.enabled = true;
        cfg.jailer = "/mock/jailer".into();
        cfg.templates.init_ready_init_sha256 = "0".repeat(64);
    })
    .await;
    assert!(wrong.m.named_memory_profiles().is_empty());
    let (enabled, _) = reviewed_builder().await;
    assert_eq!(enabled.m.named_memory_profiles(), ["init-ready-v1"]);
}

#[tokio::test]
async fn index_and_config_digest_levels_are_not_interchangeable_at_seal() {
    let (h, builder) = reviewed_builder().await;
    let e = h.m.entry(&builder.id).unwrap();
    h.host_calls();
    e.rec.lock().unwrap().image_digest =
        "sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412".into();
    assert!(h
        .m
        .snapshot(
            &builder.id,
            api::SnapshotRequest {
                memory: true,
                template: true,
                ..Default::default()
            }
        )
        .await
        .is_err());
    {
        let mut r = e.rec.lock().unwrap();
        r.image_digest = ALPINE.split('@').nth(1).unwrap().into();
        r.image_config_digest =
            "sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412".into();
    }
    assert!(h
        .m
        .snapshot(
            &builder.id,
            api::SnapshotRequest {
                memory: true,
                template: true,
                ..Default::default()
            }
        )
        .await
        .is_err());
    assert!(!h.host_calls().iter().any(|s| s.starts_with("snapshot ")));
}

mod recovery;

mod seed_lock;

mod warm;

pub(in crate::machine) mod launch_identity;

#[tokio::test]
async fn seal_sync_unknown_error_and_timeout_fail_before_pause() {
    for fault in [1, 2, 3] {
        let (h, builder) = reviewed_builder().await;
        h.fs_sync_fault(fault);
        h.host_calls();
        let error =
            h.m.snapshot(
                &builder.id,
                api::SnapshotRequest {
                    memory: true,
                    template: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("fs_sync"), "{error}");
        assert!(!h.host_calls().iter().any(|s| s.starts_with("snapshot ")));
    }
}
