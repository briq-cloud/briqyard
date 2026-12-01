//! Tests of the root disk's size, chosen per machine from the host's list (ADR 0153).

use super::*;
use sha2::{Digest, Sha256};

const ROOT_BIG: u32 = 25;

/// A harness whose host offers 8 GB (its default) and 25 GB root disks, with `IMAGE` built at both.
async fn sized() -> Harness {
    let h = harness_config(|c| {
        c.network.range = "10.64.0.0/22".into();
        c.capacity = crate::config::Capacity {
            memory_mb: 4096,
            vcpus: 1000,
            ..Default::default()
        };
        c.root_disk_sizes_gb = vec![8, ROOT_BIG];
    })
    .await;
    h.ready().await;
    h.m.inner
        .images
        .seed_sized(IMAGE, ImageConfig::default(), ROOT_BIG)
        .await
        .unwrap();
    h.pool.calls();
    h
}

fn digest() -> &'static str {
    IMAGE.split('@').nth(1).unwrap()
}

async fn root_gb(h: &Harness, id: &str) -> u64 {
    h.pool.zfs.volsize(&format!("m/{id}/root")).await.unwrap() >> 30
}

fn at(root: Option<u32>, mut req: api::CreateMachineRequest) -> api::CreateMachineRequest {
    req.root_disk_gb = root;
    req
}

#[tokio::test]
async fn an_image_key_follows_the_root_size_and_the_default_keeps_its_key() {
    let h = sized().await;
    let images = &h.m.inner.images;
    assert_ne!(images.key(digest(), 8), images.key(digest(), ROOT_BIG));
    assert_eq!(images.key(digest(), 8), images.key(digest(), 8));
    // The key an upgraded host already has for its default size: digest, init hash, size.
    let old = hex::encode(Sha256::digest(
        format!("{}|{}|8", digest(), images.init_sha256()).as_bytes(),
    ));
    assert_eq!(images.key(digest(), 8), old[..20]);
}

#[tokio::test]
async fn a_create_takes_a_root_the_host_lists_and_clones_the_image_built_at_it() {
    let h = sized().await;
    let big =
        h.m.create_made(at(Some(ROOT_BIG), h.request("big")))
            .await
            .unwrap();
    assert_eq!(big.root_disk_gb, ROOT_BIG);
    let rec = h.stored(&big.id).unwrap();
    assert_eq!(rec.root_disk_gb, ROOT_BIG);
    assert_eq!(rec.image_key, h.m.inner.images.key(digest(), ROOT_BIG));
    assert_eq!(root_gb(&h, &big.id).await, u64::from(ROOT_BIG));
    // Nothing asked: the host's default, as before, from the image built at it.
    let plain = h.m.create_made(h.request("plain")).await.unwrap();
    assert_eq!(plain.root_disk_gb, 8);
    assert_eq!(
        h.stored(&plain.id).unwrap().image_key,
        h.m.inner.images.key(digest(), 8)
    );
    let explicit =
        h.m.create_made(at(Some(8), h.request("explicit")))
            .await
            .unwrap();
    assert_eq!(explicit.root_disk_gb, 8);
}

#[tokio::test]
async fn a_root_the_host_does_not_list_is_refused_with_the_sizes_it_does() {
    let h = sized().await;
    let why = refused(h.m.create_made(at(Some(50), h.request("x"))).await);
    assert!(why.contains("root_disk_gb 50"), "{why}");
    assert!(why.contains("[8, 25]"), "{why}");
    assert!(h.m.inner.machines.lock().unwrap().is_empty());
    // A host with no list offers its default alone.
    let plain = harness("10.64.0.0/22", 4096).await;
    plain.ready().await;
    let why = refused(
        plain
            .m
            .create_made(at(Some(ROOT_BIG), plain.request("x")))
            .await,
    );
    assert!(why.contains("[8]"), "{why}");
    assert!(plain
        .m
        .create_made(at(Some(8), plain.request("y")))
        .await
        .is_ok());
}

#[tokio::test]
async fn a_fork_keeps_its_sources_root_and_refuses_the_field() {
    let h = sized().await;
    let src =
        h.m.create_made(at(Some(ROOT_BIG), h.request("src")))
            .await
            .unwrap();
    let fork = |root: Option<u32>, name: &str| api::CreateMachineRequest {
        fork: Some(api::ForkSpec {
            consistency: None,
            snapshot: None,
            machine_id: src.id.clone(),
            copy: String::new(),
        }),
        image: String::new(),
        start: Some(false),
        root_disk_gb: root,
        ..h.request(name)
    };
    for root in [Some(8), Some(ROOT_BIG)] {
        let why = refused(h.m.create_made(fork(root, "bad")).await);
        assert!(why.contains("fork and a restore"), "{root:?}: {why}");
    }
    let f = h.m.create_made(fork(None, "ok")).await.unwrap();
    assert_eq!(f.root_disk_gb, ROOT_BIG);
    assert_eq!(h.stored(&f.id).unwrap().root_disk_gb, ROOT_BIG);
    assert_eq!(root_gb(&h, &f.id).await, u64::from(ROOT_BIG));
}

#[tokio::test]
async fn the_root_disk_made_again_keeps_the_machines_size() {
    let h = sized().await;
    h.m.inner
        .images
        .seed_sized(IMAGE2, ImageConfig::default(), ROOT_BIG)
        .await
        .unwrap();
    let m =
        h.m.create_made(at(Some(ROOT_BIG), h.request("web")))
            .await
            .unwrap();
    h.m.stop(&m.id, Duration::from_secs(1), false, None)
        .await
        .unwrap();
    h.m.update(&m.id, spec(|s| s.image = Some(IMAGE2.into())), None)
        .await
        .unwrap();
    h.m.start(&m.id, None).await.unwrap();
    let rec = h.stored(&m.id).unwrap();
    let digest2 = IMAGE2.split('@').nth(1).unwrap();
    assert_eq!(rec.root_disk_gb, ROOT_BIG);
    assert_eq!(rec.root_key, h.m.inner.images.key(digest2, ROOT_BIG));
    assert_eq!(root_gb(&h, &m.id).await, u64::from(ROOT_BIG));
}

/// A record as the daemon wrote it before the field, from `origin/main`'s serializer.
const BEFORE: &str = include_str!("record_before_root_disk.json");

#[test]
fn a_record_from_before_the_field_keeps_its_bytes_and_reads_the_hosts_default() {
    // Journals fingerprint a record's serialization: the bytes of a record that names no root
    // are the bytes of one from before, so the fingerprints stay valid across an upgrade.
    assert_eq!(
        hex::encode(Sha256::digest(BEFORE.as_bytes())),
        "1d82093e63f463bb1ec9615ed3cee7018284243e87a4d6823aea9011ded8885b"
    );
    let old: Record = serde_json::from_str(BEFORE).unwrap();
    assert_eq!(old.root_disk_gb, 0);
    assert_eq!(serde_json::to_string(&old).unwrap(), BEFORE);
    assert_eq!(serde_json::to_string(&record()).unwrap(), BEFORE);
    assert_eq!(old.root_gb(8), 8);
    assert_eq!(
        old.root_gb(16),
        16,
        "no root named: the host's default, whatever it is"
    );
    let named = Record {
        root_disk_gb: 25,
        ..old
    };
    assert_eq!(named.root_gb(8), 25);
    assert_eq!(
        serde_json::to_value(&named).unwrap()["root_disk_gb"],
        25,
        "a named root is written"
    );
}

#[tokio::test]
async fn a_create_needs_the_pool_to_hold_its_root_and_its_volume() {
    let h = sized().await;
    h.pool
        .answer("used,available", &format!("0\n{}\n", 30u64 << 30));
    let mut req = at(Some(ROOT_BIG), h.request("a"));
    req.volume = Some(api::VolumeSpec {
        size_gb: 10,
        mount: "/data".into(),
    });
    let err = h.m.create_made(req).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "the host is full: the pool has 30.0 GB free, the disks ask 35 GB"
    );
    assert!(h.m.inner.machines.lock().unwrap().is_empty());
    // Room for the root alone: a create with no volume is admitted.
    assert!(h
        .m
        .create_made(at(Some(ROOT_BIG), h.request("b")))
        .await
        .is_ok());
    h.pool
        .answer("used,available", &format!("0\n{}\n", 7u64 << 30));
    let err = h.m.create_made(h.request("c")).await.unwrap_err();
    assert!(matches!(err, MError::Capacity(_)), "{err:?}");
}

#[tokio::test]
async fn the_disks_a_create_asks_are_summed_without_wrapping() {
    let h = sized().await;
    h.pool
        .answer("used,available", &format!("0\n{}\n", 30u64 << 30));
    let mut req = h.request("a");
    req.volume = Some(api::VolumeSpec {
        size_gb: u32::MAX,
        mount: "/data".into(),
    });
    let err = h.m.create_made(req).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "the host is full: the pool has 30.0 GB free, the disks ask {} GB",
            u64::from(u32::MAX) + 8
        )
    );
    assert!(h.m.inner.machines.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_status_gives_the_default_root_and_the_sizes_the_host_lists() {
    let h = sized().await;
    assert_eq!(h.m.default_root_disk_gb(), 8);
    assert_eq!(h.m.root_disk_sizes_gb(), [8, ROOT_BIG]);
    let plain = harness_config(|_| {}).await;
    assert_eq!(
        plain.m.root_disk_sizes_gb(),
        [8],
        "the default alone when none is listed"
    );
}
