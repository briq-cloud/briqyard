//! Image builds, pulls and removals.

use super::builds::{take, Turn};
use super::gc::removed;
use super::limits::{Limits, MAX_CONFIG_BYTES};
use super::pull::{check_layers, parse_config, pulled};
use super::*;
use oci_client::manifest::OciImageManifest;
use std::path::Path;

#[test]
fn a_removal_is_an_event_that_says_why() {
    let im = Image {
        config_digest: String::new(),
        r#ref: "alpine:3.20".into(),
        digest: "sha256:abc".into(),
        key: "k1".into(),
        config: ImageConfig::default(),
        size_gb: 8,
        built_at: Utc::now(),
    };
    let dir = tempfile::tempdir().unwrap();
    let log = Events::open(dir.path()).unwrap();
    for how in [Removal::Request, Removal::Unused, Removal::DiskPressure] {
        log.emit(removed(&im, how));
    }
    let evs = log.read(0, &Default::default(), 10).unwrap().events;
    let got: Vec<(&str, &str, &str)> = evs
        .iter()
        .map(|e| {
            (
                e.reason.as_str(),
                e.message.as_str(),
                e.data.as_ref().unwrap()["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "image_removed",
                "removed alpine:3.20: on request",
                "request"
            ),
            (
                "image_removed",
                "removed alpine:3.20: unused past image_keep_days",
                "unused"
            ),
            (
                "image_removed",
                "removed alpine:3.20: unused, the pool under its free threshold",
                "disk_pressure"
            ),
        ]
    );
    assert_eq!(
        evs[0].data,
        Some(serde_json::json!({
            "image": "alpine:3.20", "digest": "sha256:abc", "key": "k1", "reason": "request"
        }))
    );
}

#[test]
fn a_pull_is_an_event_with_its_digest_source_and_time() {
    let dir = tempfile::tempdir().unwrap();
    let log = Events::open(dir.path()).unwrap();
    log.emit(pulled(
        "alpine:3.20",
        "sha256:abc",
        Some("10.0.0.2:7440"),
        std::time::Duration::from_millis(1000),
    ));
    log.emit(pulled(
        "alpine:3.20",
        "sha256:abc",
        None,
        std::time::Duration::from_millis(4240),
    ));
    let mut evs = log.read(0, &Default::default(), 2).unwrap().events;
    assert_eq!(
        evs[0].message,
        "pulled alpine:3.20 in 1 s through 10.0.0.2:7440"
    );
    assert_eq!(evs[0].data.as_ref().unwrap()["from"], "10.0.0.2:7440");
    let e = evs.remove(1);
    assert_eq!(
        (e.reason.as_str(), e.message.as_str()),
        ("image_pulled", "pulled alpine:3.20 in 4.2 s")
    );
    assert_eq!(
        e.data,
        Some(
            serde_json::json!({"image": "alpine:3.20", "digest": "sha256:abc", "from": "registry", "seconds": 4.2})
        )
    );
    assert_eq!(e.machine_id, "");
}

#[test]
fn config_parsing() {
    let c = parse_config(br#"{"config":{"Entrypoint":["docker-entrypoint.sh"],"Cmd":["postgres"],"Env":["PATH=/usr/bin","PGDATA=/var/lib/postgresql/data"],"WorkingDir":"","User":"","Volumes":{"/var/lib/postgresql/data":{}},"ExposedPorts":{"5432/tcp":{}}}}"#).unwrap();
    assert_eq!(c.entrypoint, vec!["docker-entrypoint.sh"]);
    assert_eq!(c.env["PGDATA"], "/var/lib/postgresql/data");
    assert_eq!(c.volumes, vec!["/var/lib/postgresql/data"]);
    assert_eq!(c.exposed_ports, vec![5432]);
}

#[test]
fn layers_are_checked_before_any_pull() {
    let manifest = |layers: serde_json::Value| -> OciImageManifest {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 2,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:c0", "size": 1},
            "layers": layers
        }))
        .unwrap()
    };
    let err = check_layers(&manifest(serde_json::json!([]))).unwrap_err();
    assert_eq!(err.to_string(), "image has no layers");
    let ok = serde_json::json!({"mediaType": oci_client::manifest::IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE, "digest": "sha256:a1", "size": 1});
    check_layers(&manifest(serde_json::json!([ok]))).unwrap();
    let odd = serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar+xz", "digest": "sha256:b2", "size": 1});
    let err = check_layers(&manifest(serde_json::json!([ok, odd]))).unwrap_err();
    assert_eq!(err.to_string(), "layer 2: its media type is not supported");
}

/// A build whose future is dropped half way frees its key: a waiter wakes and the next
/// `ensure` of the key builds instead of waiting forever.
#[tokio::test]
async fn a_dropped_build_frees_its_key_and_wakes_its_waiters() {
    use futures::FutureExt;
    let building: Builds = Mutex::new(HashMap::new());
    let Turn::Build(slot, _want) = take(&building, "k") else {
        panic!("the first taker builds");
    };
    let Turn::Wait(mut rx, _waiting) = take(&building, "k") else {
        panic!("the second waits");
    };
    assert!(
        rx.changed().now_or_never().is_none(),
        "nothing to wake on yet"
    );
    drop(slot);
    assert!(rx.changed().now_or_never().is_some(), "woken by the drop");
    assert!(building.lock().unwrap().is_empty());
    assert!(matches!(take(&building, "k"), Turn::Build(..)));
    // A build that ended normally frees the key the same way.
    let Turn::Build(slot, _want) = take(&building, "k2") else {
        panic!();
    };
    drop(slot);
    assert!(matches!(take(&building, "k2"), Turn::Build(..)));
}

/// A registry on loopback serving manifests by tag or digest and blobs by digest, and
/// logging each request as `METHOD manifests/<ref>` or `GET blobs/<digest>`.
#[derive(Default)]
struct FakeRegistry {
    manifests: HashMap<String, (Vec<u8>, String)>,
    blobs: HashMap<String, Vec<u8>>,
    /// Blobs whose answer begins and never ends.
    stalled: Vec<String>,
    /// Asks every request for a Basic login, any one.
    login: bool,
    log: Mutex<Vec<String>>,
}

fn sha(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(b)))
}

impl FakeRegistry {
    /// An image of one config and one layer, under `tag` and its digest. Its digest.
    fn add(&mut self, tag: &str, layer: &[u8]) -> String {
        let config = br#"{"config":{"Cmd":["sh"]}}"#.to_vec();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": oci_client::manifest::OCI_IMAGE_MEDIA_TYPE,
            "config": {"mediaType": oci_client::manifest::IMAGE_CONFIG_MEDIA_TYPE,
                       "digest": sha(&config), "size": config.len()},
            "layers": [{"mediaType": oci_client::manifest::IMAGE_LAYER_MEDIA_TYPE,
                        "digest": sha(layer), "size": layer.len()}],
        }))
        .unwrap();
        let digest = sha(&manifest);
        self.blobs.insert(sha(&config), config);
        self.blobs.insert(sha(layer), layer.to_vec());
        self.manifests
            .insert(tag.into(), (manifest.clone(), digest.clone()));
        self.manifests
            .insert(digest.clone(), (manifest, digest.clone()));
        digest
    }

    fn requests(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// Serves on a loopback port: its `host:port`.
    async fn serve(self) -> (String, std::sync::Arc<FakeRegistry>) {
        use axum::http::{header, Method, StatusCode, Uri};
        use axum::response::IntoResponse;
        let me = std::sync::Arc::new(self);
        let state = me.clone();
        let app = axum::Router::new().fallback(
            move |method: Method, uri: Uri, headers: axum::http::HeaderMap| {
                let f = state.clone();
                async move {
                    if f.login && !headers.contains_key(header::AUTHORIZATION) {
                        let ask = [(header::WWW_AUTHENTICATE, "Basic realm=\"r\"")];
                        return (StatusCode::UNAUTHORIZED, ask).into_response();
                    }
                    let path = uri.path().to_string();
                    if path == "/v2/" {
                        return StatusCode::OK.into_response();
                    }
                    let (kind, name) =
                        match (path.rsplit_once("/manifests/"), path.rsplit_once("/blobs/")) {
                            (Some((_, r)), _) => ("manifests", r.to_string()),
                            (_, Some((_, d))) => ("blobs", d.to_string()),
                            _ => return StatusCode::NOT_FOUND.into_response(),
                        };
                    f.log
                        .lock()
                        .unwrap()
                        .push(format!("{method} {kind}/{name}"));
                    if kind == "blobs" && f.stalled.contains(&name) {
                        let never = futures::stream::pending::<std::io::Result<Vec<u8>>>();
                        return axum::body::Body::from_stream(never).into_response();
                    }
                    let found = match kind {
                        "manifests" => f.manifests.get(&name).map(|(b, d)| {
                            (
                                oci_client::manifest::OCI_IMAGE_MEDIA_TYPE,
                                b.clone(),
                                d.clone(),
                            )
                        }),
                        _ => f
                            .blobs
                            .get(&name)
                            .map(|b| ("application/octet-stream", b.clone(), name.clone())),
                    };
                    match found {
                        Some((media_type, body, digest)) => (
                            [
                                (header::CONTENT_TYPE, media_type.to_string()),
                                (
                                    header::HeaderName::from_static("docker-content-digest"),
                                    digest,
                                ),
                            ],
                            body,
                        )
                            .into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = l.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(l, app).await });
        (host, me)
    }
}

/// A builder whose registries are `origin` (the image's) and its mirror at `mirror`, both
/// plain HTTP on loopback.
async fn builder(dir: &Path, origin: &str, mirror: &str) -> Builder {
    let fake = crate::zfs::fake::Fake::open("byard").await.unwrap();
    let init = dir.join("init");
    std::fs::write(&init, b"init").unwrap();
    let mirror = Mirror::parse(origin, &format!("http://{mirror}")).unwrap();
    let mut b = Builder::new(
        fake.zfs.clone(),
        dir.join("images"),
        init,
        8,
        vec![mirror.clone()],
    )
    .unwrap();
    let plain = [origin.to_string(), mirror.host.clone()];
    dials(&mut b, &plain, std::time::Duration::from_secs(1));
    b
}

/// Gives `b` a client that takes these hosts for configured ones, over plain HTTP.
fn dials(b: &mut Builder, hosts: &[String], read_timeout: std::time::Duration) {
    b.dialer = connect(hosts, hosts, read_timeout).unwrap();
}

/// Resolves `reference` and pulls its manifest and layer as a build does: the layer's
/// bytes, and which mirror served (None: the registry).
async fn pull(
    b: &Builder,
    reference: &str,
    dir: &Path,
) -> Result<(String, Vec<u8>, Option<String>)> {
    let r: Reference = reference.parse()?;
    let digest = b.resolve(&r, reference, &RegistryAuth::Anonymous).await?;
    let mut sources = b.sources(&r, &digest);
    let (manifest, _) = b.pull_manifest(&mut sources, reference).await?;
    let file = dir.join("layer");
    b.pull_layer(&mut sources, reference, &manifest.layers[0], &file)
        .await?;
    let from = sources[0].mirror.clone();
    Ok((digest, std::fs::read(&file)?, from))
}

/// ADR 0036: a tag is asked of the registry alone, by a HEAD, and the content by its
/// digest of the mirror; the mirror's own idea of the tag is never asked.
#[tokio::test]
async fn a_tag_is_resolved_by_the_registry_and_the_content_pulled_from_the_mirror() {
    let dir = tempfile::tempdir().unwrap();
    let mut origin = FakeRegistry::default();
    let want = origin.add("1", b"the layer");
    let mut mirror = FakeRegistry::default();
    assert_eq!(mirror.add("1", b"the layer"), want);
    // The mirror says the tag is another image: it must not matter.
    mirror.add("1", b"another layer");
    let (origin_host, origin) = origin.serve().await;
    let (mirror_host, mirror) = mirror.serve().await;
    let b = builder(dir.path(), &origin_host, &mirror_host).await;
    let (digest, layer, from) = pull(&b, &format!("{origin_host}/app:1"), dir.path())
        .await
        .unwrap();
    assert_eq!(digest, want);
    assert_eq!(layer, b"the layer");
    assert_eq!(from.as_deref(), Some(mirror_host.as_str()));
    assert_eq!(origin.requests(), ["HEAD manifests/1"]);
    let asked = mirror.requests();
    assert!(asked.iter().all(|r| !r.ends_with("/1")), "{asked:?}");
    assert_eq!(asked[0], format!("GET manifests/{want}"));
    assert_eq!(asked.len(), 3, "manifest, config, layer: {asked:?}");
}

/// A mirror that is down, silent, does not have the image, or serves other bytes for the
/// digest is left for the registry, which serves the rest of the pull.
#[tokio::test]
async fn a_mirror_that_fails_or_lies_leaves_the_pull_to_the_registry() {
    let dir = tempfile::tempdir().unwrap();
    let mut origin = FakeRegistry::default();
    let want = origin.add("1", b"the layer");
    let (origin_host, origin) = origin.serve().await;
    let reference = format!("{origin_host}/app:1");

    // Down: nothing listens there.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let down = closed.local_addr().unwrap().to_string();
    drop(closed);
    // Empty: it has nothing.
    let (empty, _) = FakeRegistry::default().serve().await;
    // A lying layer: the manifest is right, the layer's bytes are not its digest.
    let mut liar = FakeRegistry::default();
    liar.add("1", b"the layer");
    let layer_digest = sha(b"the layer");
    liar.blobs
        .insert(layer_digest.clone(), b"evil layer".to_vec());
    let (lying_layer, liar) = liar.serve().await;
    // A lying manifest: other bytes under the image's digest.
    let mut forger = FakeRegistry::default();
    let other = forger.add("x", b"evil layer");
    let forged = forger.manifests[&other].clone();
    forger.manifests.insert(want.clone(), forged);
    let (lying_manifest, _) = forger.serve().await;

    // Silent: it takes the connection and never answers (bounded by the read timeout, 1 s
    // in these tests).
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quiet = silent.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            held.push(s);
        }
    });

    for mirror in [down, empty, lying_layer, lying_manifest, quiet] {
        let b = builder(dir.path(), &origin_host, &mirror).await;
        let (digest, layer, from) = pull(&b, &reference, dir.path()).await.unwrap();
        assert_eq!(
            (digest.as_str(), layer.as_slice(), from),
            (want.as_str(), &b"the layer"[..], None),
            "mirror {mirror}"
        );
    }
    // The liar served the manifest and config; only the layer came from the registry.
    assert_eq!(liar.requests().len(), 3);
    assert!(origin
        .requests()
        .contains(&format!("GET blobs/{layer_digest}")));

    // With the registry gone too, the pull fails with the registry's error.
    let b = builder(dir.path(), "127.0.0.1:9", "127.0.0.1:9").await;
    let err = pull(&b, &format!("127.0.0.1:9/app@{want}"), dir.path())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("127.0.0.1:9"), "{err:#}");
}

/// A config over its bound is more than any image's and cannot be checked against its
/// digest: a mirror that sends one is left for the registry.
#[tokio::test]
async fn a_mirror_with_an_oversized_config_leaves_the_pull_to_the_registry() {
    let dir = tempfile::tempdir().unwrap();
    let mut origin = FakeRegistry::default();
    let want = origin.add("1", b"the layer");
    let mut mirror = FakeRegistry::default();
    mirror.add("1", b"the layer");
    let config = sha(br#"{"config":{"Cmd":["sh"]}}"#);
    let bloated = vec![b' '; MAX_CONFIG_BYTES as usize + 1];
    mirror.blobs.insert(config, bloated);
    let (origin_host, _origin) = origin.serve().await;
    let (mirror_host, _mirror) = mirror.serve().await;
    let b = builder(dir.path(), &origin_host, &mirror_host).await;
    let (digest, layer, from) = pull(&b, &format!("{origin_host}/app:1"), dir.path())
        .await
        .unwrap();
    assert_eq!(
        (digest.as_str(), layer.as_slice(), from),
        (want.as_str(), &b"the layer"[..], None)
    );
}

/// A loopback server that gives every request this answer, and says in `x-had-login` whether
/// the request carried one. Its `host:port`.
pub(super) async fn answering(
    status: axum::http::StatusCode,
    name: axum::http::HeaderName,
    value: &str,
    body: &'static str,
) -> String {
    let value = value.to_string();
    let app = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
        let value = value.clone();
        async move {
            let had = headers.contains_key(axum::http::header::AUTHORIZATION);
            let had = if had { "yes" } else { "no" };
            (
                status,
                [(name, value), ("x-had-login".parse().unwrap(), had.into())],
                body,
            )
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = l.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(l, app).await });
    host
}

/// A loopback listener that counts who connects, and hangs up. Its `host:port`.
pub(super) async fn trap() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = l.local_addr().unwrap().to_string();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = hits.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = l.accept().await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    (host, hits)
}

/// A registry may have its login on another origin: it is used, when it may be connected to.
#[tokio::test]
async fn the_login_service_a_registry_names_is_used_if_it_may_be_connected_to() {
    let dir = tempfile::tempdir().unwrap();
    let (login, hits) = trap().await;
    let challenge = format!("Bearer Realm=\"https://{login}/token\",service=\"x\"");
    let status = axum::http::StatusCode::UNAUTHORIZED;
    let name = axum::http::header::WWW_AUTHENTICATE;
    let registry = answering(status, name, &challenge, "").await;
    let mut b = builder(dir.path(), "a.test", "b.test").await;
    let reference = format!("{registry}/app:1");

    let only_registry = std::slice::from_ref(&registry);
    b.dialer = connect(only_registry, only_registry, READ_TIMEOUT).unwrap();
    let err = refused(&b, &reference).await;
    assert!(err.contains("an address that is not public"), "{err}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    let both = [registry.clone(), login.clone()];
    b.dialer = connect(only_registry, &both, READ_TIMEOUT).unwrap();
    refused(&b, &reference).await;
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn nothing_a_registry_sends_is_in_the_error() {
    let dir = tempfile::tempdir().unwrap();
    let status = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
    let name = axum::http::header::SERVER;
    let registry = answering(status, name, "inner", "the inner page").await;
    let mut b = builder(dir.path(), "a.test", "b.test").await;
    dials(&mut b, std::slice::from_ref(&registry), READ_TIMEOUT);
    for reference in [
        format!("{registry}/app:1"),
        format!("{registry}/app@sha256:{}", "0".repeat(64)),
    ] {
        let err = refused(&b, &reference).await;
        assert!(err.contains("answered 500"), "{err}");
        assert!(!err.contains("inner"), "{err}");
    }
}

/// A layer the mirror does not have is asked of the registry with its login, though the
/// registry was never asked for the manifest.
#[tokio::test]
async fn a_registry_is_logged_in_to_for_the_layer_a_mirror_failed() {
    let dir = tempfile::tempdir().unwrap();
    let mut origin = FakeRegistry {
        login: true,
        ..Default::default()
    };
    let want = origin.add("1", b"the layer");
    let mut mirror = FakeRegistry::default();
    mirror.add("1", b"the layer");
    mirror.blobs.remove(&sha(b"the layer"));
    let (origin_host, _origin) = origin.serve().await;
    let (mirror_host, _mirror) = mirror.serve().await;
    let mut b = builder(dir.path(), &origin_host, &mirror_host).await;
    b.registries = vec![(origin_host.clone(), "u".into(), "p".into())];
    let reference = format!("{origin_host}/app@{want}");
    let r: Reference = reference.parse().unwrap();
    let mut sources = b.sources(&r, &want);
    let (manifest, _) = b.pull_manifest(&mut sources, &reference).await.unwrap();
    let file = dir.path().join("layer");
    b.pull_layer(&mut sources, &reference, &manifest.layers[0], &file)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"the layer");
    assert_eq!(sources[0].mirror, None);
}

/// An image of these layers, each with the size its manifest declares. Its digest.
fn add_image(f: &mut FakeRegistry, layers: &[(usize, Vec<u8>)], media_type: &str) -> String {
    let config = br#"{"config":{"Cmd":["sh"]}}"#.to_vec();
    let described: Vec<_> = layers
        .iter()
        .map(|(size, l)| {
            serde_json::json!({"mediaType": media_type, "digest": sha(l), "size": size})
        })
        .collect();
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": oci_client::manifest::OCI_IMAGE_MEDIA_TYPE,
        "config": {"mediaType": oci_client::manifest::IMAGE_CONFIG_MEDIA_TYPE,
                   "digest": sha(&config), "size": config.len()},
        "layers": described,
    }))
    .unwrap();
    let digest = sha(&manifest);
    f.blobs.insert(sha(&config), config);
    for (_, l) in layers {
        f.blobs.insert(sha(l), l.clone());
    }
    f.manifests
        .insert(digest.clone(), (manifest, digest.clone()));
    digest
}

/// A builder that pulls `digest` from `f` on loopback, with these limits, and the image's
/// reference.
async fn local(
    dir: &Path,
    f: FakeRegistry,
    digest: &str,
    limits: Limits,
) -> (std::sync::Arc<Builder>, String) {
    let (host, _) = f.serve().await;
    let mut b = builder(dir, &host, "127.0.0.1:9").await;
    let plain = [host.clone(), "127.0.0.1:9".into()];
    dials(&mut b, &plain, std::time::Duration::from_secs(60));
    b.limits = limits;
    (std::sync::Arc::new(b), format!("{host}/app@{digest}"))
}

fn small_limits() -> Limits {
    Limits {
        layer_bytes: 64 << 10,
        total_bytes: 128 << 10,
        deadline: std::time::Duration::from_secs(60),
        resolve: std::time::Duration::from_secs(60),
    }
}

/// Nothing of a refused or stopped build is left: no scratch, no key held, no turn taken.
fn assert_nothing_left(b: &Builder, dir: &Path) {
    let left: Vec<_> = std::fs::read_dir(dir.join("images"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n != "meta")
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(b.builds_under_way(), 0);
    assert_eq!(b.pulls.available_permits(), PULLS_AT_ONCE);
}

async fn refused(b: &Builder, reference: &str) -> String {
    let err = tokio::time::timeout(std::time::Duration::from_secs(20), b.ensure(reference))
        .await
        .expect("the pull ends")
        .unwrap_err();
    format!("{err:#}")
}

#[tokio::test]
async fn a_layer_larger_than_its_cap_is_refused() {
    let limits = small_limits();
    // As its manifest says, and as written when the manifest says less.
    for (declared, why) in [
        (70_000, "is larger than 65536 bytes"),
        (10, "is larger than the 10 bytes its manifest declares"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = FakeRegistry::default();
        let digest = add_image(
            &mut f,
            &[(declared, vec![7; 70_000])],
            oci_client::manifest::IMAGE_LAYER_MEDIA_TYPE,
        );
        let (b, reference) = local(dir.path(), f, &digest, limits).await;
        let err = refused(&b, &reference).await;
        assert!(err.contains(why), "{declared}: {err}");
        assert_nothing_left(&b, dir.path());
    }
}

#[test]
fn an_image_of_too_many_layers_is_refused() {
    let layer = serde_json::json!({
        "mediaType": oci_client::manifest::IMAGE_LAYER_GZIP_MEDIA_TYPE,
        "digest": "sha256:a1",
        "size": 1,
    });
    let of = |n: usize| -> OciImageManifest {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 2,
            "config": {"mediaType": oci_client::manifest::IMAGE_CONFIG_MEDIA_TYPE,
                       "digest": "sha256:c", "size": 2},
            "layers": vec![layer.clone(); n],
        }))
        .unwrap()
    };
    check_layers(&of(512)).unwrap();
    assert_eq!(
        check_layers(&of(513)).unwrap_err().to_string(),
        "image has 513 layers, more than 512"
    );
}

/// The layer is small as downloaded and large once unpacked, in one layer or across two.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_image_that_unpacks_to_more_than_its_cap_is_refused() {
    let gzipped = |name: &str, len: usize| -> (usize, Vec<u8>) {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let mut tar = tar::Builder::new(gz);
        let mut h = tar::Header::new_gnu();
        h.set_size(len as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, name, &vec![0u8; len][..]).unwrap();
        let data = tar.into_inner().unwrap().finish().unwrap();
        (data.len(), data)
    };
    for layers in [
        vec![gzipped("a", 1 << 20)],
        vec![gzipped("a", 80 << 10), gzipped("b", 80 << 10)],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = FakeRegistry::default();
        let media = oci_client::manifest::IMAGE_LAYER_GZIP_MEDIA_TYPE;
        let digest = add_image(&mut f, &layers, media);
        let (b, reference) = local(dir.path(), f, &digest, small_limits()).await;
        let err = refused(&b, &reference).await;
        assert!(err.contains("unpacks to more than 131072 bytes"), "{err}");
        assert_nothing_left(&b, dir.path());
    }
}

/// A registry that sends a manifest and then nothing of the layer.
fn stalling() -> (FakeRegistry, String) {
    let mut f = FakeRegistry::default();
    let layer = b"never sent".to_vec();
    f.stalled.push(sha(&layer));
    let digest = add_image(
        &mut f,
        &[(layer.len(), layer)],
        oci_client::manifest::IMAGE_LAYER_MEDIA_TYPE,
    );
    (f, digest)
}

#[tokio::test]
async fn a_pull_past_its_deadline_gives_its_turn_back() {
    let dir = tempfile::tempdir().unwrap();
    let (f, digest) = stalling();
    let limits = Limits {
        deadline: std::time::Duration::from_secs(1),
        ..small_limits()
    };
    let (b, reference) = local(dir.path(), f, &digest, limits).await;
    let err = refused(&b, &reference).await;
    assert!(err.contains("did not end within 1 s"), "{err}");
    assert_nothing_left(&b, dir.path());
}

/// A pull goes on while one caller wants its image, the one that started it gone or not, and
/// ends with the last.
#[tokio::test]
async fn a_pull_ends_with_the_last_caller_that_wants_it() {
    use std::time::Duration;
    use tokio::sync::oneshot;
    for builder_leaves_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (f, digest) = stalling();
        let (b, reference) = local(dir.path(), f, &digest, small_limits()).await;
        let call = |leave: oneshot::Receiver<()>| {
            let (b, reference) = (b.clone(), reference.clone());
            tokio::spawn(async move {
                let gone = async {
                    let _ = leave.await;
                };
                b.ensure_noting(&reference, || {}, gone).await.map(drop)
            })
        };
        let (leave_first, first_left) = oneshot::channel();
        let first = call(first_left);
        while b.builds_under_way() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (leave_second, second_left) = oneshot::channel();
        let second = call(second_left);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let (leave, left, stay, stays) = if builder_leaves_first {
            (leave_first, first, leave_second, second)
        } else {
            (leave_second, second, leave_first, first)
        };
        leave.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(b.builds_under_way(), 1, "another still wants the image");
        assert!(!stays.is_finished());
        // A waiter that left is done; a builder that left still pulls for the other.
        assert_eq!(left.is_finished(), !builder_leaves_first);
        stay.send(()).unwrap();
        for call in [left, stays] {
            let done = tokio::time::timeout(Duration::from_secs(10), call).await;
            let err = done.expect("the pull ends").unwrap().unwrap_err();
            assert!(err.to_string().contains("nothing waits for it"), "{err}");
        }
        assert_nothing_left(&b, dir.path());
    }
}

#[tokio::test]
async fn a_registry_that_never_names_a_tag_is_given_up_on() {
    let dir = tempfile::tempdir().unwrap();
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = silent.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            held.push(s);
        }
    });
    let mut b = builder(dir.path(), &host, "127.0.0.1:9").await;
    dials(
        &mut b,
        std::slice::from_ref(&host),
        std::time::Duration::from_secs(60),
    );
    b.limits.resolve = std::time::Duration::from_secs(1);
    let err = refused(&b, &format!("{host}/app:1")).await;
    assert!(err.contains("no answer within 1 s"), "{err}");
    assert_nothing_left(&b, dir.path());
}

#[tokio::test]
async fn scratch_left_by_a_daemon_that_died_is_removed_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let left = dir.path().join("images/extract-0123/root");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::write(left.join("file"), b"x").unwrap();
    let b = builder(dir.path(), "a.test", "b.test").await;
    assert_nothing_left(&b, dir.path());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_guest_disk_has_no_orphan_file_whatever_the_host_defaults_to() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("mke2fs.conf");
    std::fs::write(
        &conf,
        "[fs_types]\next4 = {\nfeatures = has_journal,extent,orphan_file\n}\n",
    )
    .unwrap();
    let disk = dir.path().join("disk");
    std::fs::File::create(&disk)
        .unwrap()
        .set_len(64 << 20)
        .unwrap();
    let out = mkfs_ext4("data")
        .env("MKE2FS_CONFIG", &conf)
        .arg(&disk)
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The superblock starts at byte 1024; `s_feature_compat` is at 0x5c in it, and
    // `orphan_file` is its 0x1000.
    let superblock = std::fs::read(&disk).unwrap();
    let compat = u32::from_le_bytes(superblock[1024 + 0x5c..1024 + 0x60].try_into().unwrap());
    assert_eq!(compat & 0x1000, 0);
}
