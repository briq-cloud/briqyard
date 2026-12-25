//! Pulling an image from its registry or a mirror and building its root disk.

use crate::events::Ev;
use crate::store::write_private;
use anyhow::{anyhow, Context, Result};
use briqyard_api::reason;
use chrono::{DateTime, Utc};
use oci_client::errors::OciDistributionError;
use oci_client::manifest::OciImageManifest;
use oci_client::secrets::RegistryAuth;
use oci_client::Reference;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

use super::builds::{take, Turn};
use super::dial::{said, Session};
#[cfg(target_os = "linux")]
use super::extract::{apply_layer_within, prepare_root};
use super::limits::{Budget, Capped, MAX_CONFIG_BYTES, MAX_LAYERS};
use super::{Builder, Image, ImageConfig, SNAP};
use std::future::Future;
use tokio_util::sync::CancellationToken;

/// The daemon runs on Linux alone: elsewhere, a build fails at its first layer.
#[cfg(not(target_os = "linux"))]
fn apply_layer_within(_: &Path, _: &str, _: std::fs::File, _: &Budget) -> Result<usize> {
    Err(anyhow!("image extraction needs Linux (openat2)"))
}

#[cfg(not(target_os = "linux"))]
fn prepare_root(_: &Path, _: &Path) -> Result<()> {
    Err(anyhow!("image extraction needs Linux (openat2)"))
}

/// The layer kinds the extractor reads: tar, plain or compressed with gzip or zstd.
const LAYER_MEDIA_TYPES: &[&str] = &[
    oci_client::manifest::IMAGE_LAYER_MEDIA_TYPE,
    oci_client::manifest::IMAGE_LAYER_GZIP_MEDIA_TYPE,
    oci_client::manifest::IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE,
    oci_client::manifest::IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE,
    "application/vnd.oci.image.layer.v1.tar+zstd",
];

/// What a reference last resolved to, kept on disk: when the registry refuses (a rate limit,
/// an outage), the image already on the host serves.
#[derive(Serialize, Deserialize)]
struct Resolution {
    reference: String,
    digest: String,
    at: DateTime<Utc>,
}

/// Where a pull's content comes from: the registry's mirror first when it has one, then the
/// registry. Both by the same digest, so either serves the same bytes or fails.
pub(super) struct Source {
    reference: Reference,
    session: Session,
    auth: RegistryAuth,
    /// The mirror's host; None for the registry itself.
    pub(super) mirror: Option<String>,
}

impl Builder {
    /// Returns the built image for `reference`, pulling and building it when the host has not
    /// seen it. Concurrent calls for one image share a build.
    pub async fn ensure(&self, reference: &str) -> Result<Image> {
        self.ensure_noting(reference, || {}, std::future::pending())
            .await
    }

    /// `ensure`, calling `pulling` once when this call waits for a pull: its own, a turn for
    /// one, or another call's of the same image (a create's `pulling` event, ADR 0048).
    /// Once `gone` resolves this caller no longer wants the image: a wait ends at once, and a
    /// pull nobody else wants is stopped.
    pub async fn ensure_noting(
        &self,
        reference: &str,
        pulling: impl Fn(),
        gone: impl Future<Output = ()>,
    ) -> Result<Image> {
        tokio::pin!(gone);
        let unwanted = || anyhow!("pull {reference}: nothing waits for it any more");
        #[cfg(test)]
        self.ensure_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let noted = std::sync::Once::new();
        let pulling = || noted.call_once(&pulling);
        let r: Reference = reference
            .parse()
            .map_err(|e| anyhow!("image {reference:?}: {e}"))?;
        let auth = self.auth_for(&r);
        let digest = tokio::select! {
            d = self.resolve(&r, reference, &auth) => d?,
            () = &mut gone => return Err(unwanted()),
        };
        let key = self.key(&digest);
        // One build at a time per key.
        loop {
            match take(&self.building, &key) {
                Turn::Build(slot, want) => {
                    // Boxed: a create's future holds this one, on a worker's small stack.
                    let mut build = Box::pin(self.ensure_locked(
                        &r,
                        reference,
                        &digest,
                        &key,
                        pulling,
                        slot.unwanted(),
                    ));
                    return tokio::select! {
                        built = &mut build => built,
                        // The build goes on for the others who want it, if any.
                        () = &mut gone => {
                            drop(want);
                            build.await
                        }
                    };
                }
                Turn::Wait(mut rx, _want) => {
                    pulling();
                    // Returns when the builder is done, however it ended.
                    tokio::select! {
                        _ = rx.changed() => {}
                        () = &mut gone => return Err(unwanted()),
                    }
                    if let Some(image) = self.load(&key) {
                        return Ok(image);
                    }
                    // No image: the build failed or its future was dropped. Take a turn.
                }
            }
        }
    }

    fn resolution_path(&self, reference: &str) -> PathBuf {
        let h = hex::encode(Sha256::digest(reference.as_bytes()));
        self.dir.join("meta").join(format!("ref-{}.json", &h[..20]))
    }

    /// The digest a reference names: pinned in the reference, remembered from a recent answer,
    /// asked of the registry, or, when the registry refuses, the one the host already built.
    /// A tag is asked of the registry itself, never of a mirror (ADR 0036), with a `HEAD`,
    /// which Docker Hub does not count as a pull: the digest is the one the registry names
    /// (an index's for a multi-platform image), and everything pulled after is checked by it.
    pub(super) async fn resolve(
        &self,
        r: &Reference,
        reference: &str,
        auth: &RegistryAuth,
    ) -> Result<String> {
        if let Some(d) = r.digest() {
            return Ok(d.to_string());
        }
        if let Some((d, at)) = self.resolved.lock().unwrap().get(reference) {
            if at.elapsed() < self.resolve_ttl {
                return Ok(d.clone());
            }
        }
        let limit = self.limits.resolve;
        let asked = tokio::time::timeout(limit, self.ask_digest(r, auth))
            .await
            .map_err(|_| anyhow!("no answer within {} s", limit.as_secs()))
            .and_then(|answer| answer.map_err(|err| anyhow!(said(&err))));
        match asked {
            Ok(digest) => {
                self.resolved.lock().unwrap().insert(
                    reference.to_string(),
                    (digest.clone(), std::time::Instant::now()),
                );
                let rec = Resolution {
                    reference: reference.to_string(),
                    digest: digest.clone(),
                    at: Utc::now(),
                };
                let _ = write_private(
                    &self.resolution_path(reference),
                    &serde_json::to_vec(&rec).unwrap_or_default(),
                );
                Ok(digest)
            }
            Err(err) => {
                let last: Option<Resolution> = std::fs::read(self.resolution_path(reference))
                    .ok()
                    .and_then(|d| serde_json::from_slice(&d).ok());
                match last {
                    Some(rec) if self.load(&self.key(&rec.digest)).is_some() => {
                        tracing::warn!(
                            image = reference,
                            digest = rec.digest,
                            resolved_at = %rec.at,
                            err = %err,
                            "registry refused; the image already on the host serves"
                        );
                        Ok(rec.digest)
                    }
                    _ => Err(err).with_context(|| format!("pull {reference}")),
                }
            }
        }
    }

    /// The digest a tag names, asked of the registry.
    async fn ask_digest(
        &self,
        r: &Reference,
        auth: &RegistryAuth,
    ) -> Result<String, OciDistributionError> {
        let mut session = self.dialer.session();
        match session.client.fetch_manifest_digest(r, auth).await {
            Err(err) if session.retrust(&err) => {
                session.client.fetch_manifest_digest(r, auth).await
            }
            answer => answer,
        }
    }

    async fn ensure_locked(
        &self,
        r: &Reference,
        reference: &str,
        digest: &str,
        key: &str,
        pulling: impl Fn(),
        unwanted: impl Future<Output = ()>,
    ) -> Result<Image> {
        if let Some(cached) = self.load(key) {
            if self.zfs.exists(&cached.dataset()).await? {
                return Ok(cached);
            }
        }
        pulling();
        tokio::pin!(unwanted);
        // A turn among the pulls of other images; the creates of this one wait on its key.
        let _turn = tokio::select! {
            turn = self.pulls.acquire() => turn?,
            () = &mut unwanted => {
                return Err(anyhow!("pull {reference}: nothing waits for it any more"));
            }
        };
        // From here the pull has a deadline. Stopping it is asked of it, not forced on it:
        // it ends by its own error path, which removes what it made.
        let stop = CancellationToken::new();
        let mut build = Box::pin(self.pull_and_build(r, reference, digest, key, &stop));
        let why = tokio::select! {
            built = &mut build => return built,
            () = tokio::time::sleep(self.limits.deadline) => format!(
                "it did not end within {} s",
                self.limits.deadline.as_secs()
            ),
            () = &mut unwanted => "nothing waits for it any more".into(),
        };
        stop.cancel();
        build.await.map_err(|_| anyhow!("pull {reference}: {why}"))
    }

    async fn pull_and_build(
        &self,
        r: &Reference,
        reference: &str,
        digest: &str,
        key: &str,
        stop: &CancellationToken,
    ) -> Result<Image> {
        tracing::info!(image = reference, digest, key, "building image");
        let started = std::time::Instant::now();
        // Pulled by the digest resolved above, so a tag moved since names the same build.
        let mut sources = self.sources(r, digest);
        let (manifest, config) = stop
            .run_until_cancelled(self.pull_manifest(&mut sources, reference))
            .await
            .context("the pull was stopped")?
            .with_context(|| format!("pull {reference}"))?;
        check_layers(&manifest)?;
        self.check_declared_sizes(&manifest)?;
        let config = parse_config(config.as_bytes())?;
        let image = Image {
            r#ref: reference.to_string(),
            digest: digest.to_string(),
            config_digest: manifest.config.digest.clone(),
            key: key.to_string(),
            config,
            size_gb: self.root_gb,
            built_at: Utc::now(),
        };
        // The image's record is part of the build: a disk without one is never collected.
        let mut built = self.build(&mut sources, &manifest, &image, stop).await;
        if built.is_ok() {
            let record = serde_json::to_vec_pretty(&image)?;
            built = write_private(&self.meta_path(key), &record);
        }
        if let Err(e) = built {
            let _ = self.zfs.destroy(&image.dataset()).await;
            let _ = std::fs::remove_dir_all(self.dir.join(format!("extract-{}", image.key)));
            return Err(e);
        }
        if let Some(ev) = &self.events {
            let from = sources[0].mirror.as_deref();
            ev.emit(pulled(reference, digest, from, started.elapsed()));
        }
        Ok(image)
    }

    /// Where `digest` of `r` is pulled from: its registry's mirror, then the registry. The
    /// daemon sends a mirror no credentials: a mirror of a private registry holds its own.
    pub(super) fn sources(&self, r: &Reference, digest: &str) -> Vec<Source> {
        let mut out = Vec::with_capacity(2);
        if let Some(m) = self.mirrors.iter().find(|m| m.registry == r.registry()) {
            out.push(Source {
                reference: Reference::with_digest(
                    m.host.clone(),
                    r.repository().to_string(),
                    digest.to_string(),
                ),
                session: self.dialer.session(),
                auth: RegistryAuth::Anonymous,
                mirror: Some(m.host.clone()),
            });
        }
        out.push(Source {
            reference: r.clone_with_digest(digest.to_string()),
            session: self.dialer.session(),
            auth: self.auth_for(r),
            mirror: None,
        });
        out
    }

    /// The image's manifest and config, from the first source that serves them.
    pub(super) async fn pull_manifest(
        &self,
        sources: &mut Vec<Source>,
        reference: &str,
    ) -> Result<(OciImageManifest, String)> {
        loop {
            let s = &sources[0];
            let client = &s.session.client;
            let (what, err) = match client.pull_image_manifest(&s.reference, &s.auth).await {
                Ok((manifest, _)) => {
                    let mut config = Capped::new(Vec::new(), MAX_CONFIG_BYTES);
                    let got = client
                        .pull_blob(&s.reference, &manifest.config, &mut config)
                        .await;
                    if config.over {
                        let why = format!("image config is larger than {MAX_CONFIG_BYTES} bytes");
                        fall_back(sources, reference, "config", why)?;
                        continue;
                    }
                    match got {
                        Ok(()) => {
                            let config = String::from_utf8(config.inner).context("image config")?;
                            return Ok((manifest, config));
                        }
                        Err(err) => ("config", err),
                    }
                }
                Err(err) => ("manifest", err),
            };
            if !sources[0].session.retrust(&err) {
                fall_back(sources, reference, what, said(&err))?;
            }
        }
    }

    /// One layer into `path`, from the first source that serves it.
    pub(super) async fn pull_layer(
        &self,
        sources: &mut Vec<Source>,
        reference: &str,
        layer: &oci_client::manifest::OciDescriptor,
        path: &Path,
    ) -> Result<()> {
        // What the manifest declares, so that the layers together stay under the total that
        // was checked before the first.
        let declared = u64::try_from(layer.size).unwrap_or(0);
        let max = declared.min(self.limits.layer_bytes);
        loop {
            let s = &sources[0];
            // A new file for each try, made at once: a write or an open a dropped try left
            // behind never touches the next one's.
            let _ = std::fs::remove_file(path);
            let file = tokio::fs::File::from_std(std::fs::File::create_new(path)?);
            let mut out = Capped::new(file, max);
            let got = s
                .session
                .client
                .pull_blob(&s.reference, layer, &mut out)
                .await;
            if out.over {
                let why = format!(
                    "layer {} is larger than the {max} bytes its manifest declares",
                    named(&layer.digest)
                );
                fall_back(sources, reference, &layer.digest, why)?;
                continue;
            }
            match got {
                Ok(()) => return Ok(out.inner.flush().await?),
                Err(OciDistributionError::IoError(err)) => {
                    return Err(err)
                        .with_context(|| format!("write layer {}", named(&layer.digest)));
                }
                Err(err) => {
                    if !sources[0].session.retrust(&err) {
                        fall_back(sources, reference, &layer.digest, said(&err))
                            .with_context(|| format!("pull layer {}", named(&layer.digest)))?;
                    }
                }
            }
        }
    }

    /// Refuses an image whose manifest already says it is too large, before any layer is
    /// pulled. What is written is counted all the same: a manifest may say anything.
    fn check_declared_sizes(&self, manifest: &OciImageManifest) -> Result<()> {
        let (layer_max, total_max) = (self.limits.layer_bytes, self.limits.total_bytes);
        let mut total = 0u64;
        for layer in &manifest.layers {
            let size = u64::try_from(layer.size).unwrap_or(0);
            if size > layer_max {
                return Err(anyhow!(
                    "layer {} is larger than {layer_max} bytes, the root disk's size",
                    named(&layer.digest)
                ));
            }
            total = total.saturating_add(size);
        }
        if total > total_max {
            return Err(anyhow!(
                "the image's layers are larger than {total_max} bytes, twice the root disk"
            ));
        }
        Ok(())
    }

    async fn build(
        &self,
        sources: &mut Vec<Source>,
        manifest: &OciImageManifest,
        image: &Image,
        stop: &CancellationToken,
    ) -> Result<()> {
        let scratch = self.dir.join(format!("extract-{}", image.key));
        let _ = std::fs::remove_dir_all(&scratch);
        let root = scratch.join("root");
        std::fs::create_dir_all(&root)?;
        // One layer at a time, in manifest order: streamed to a file, applied from it. The
        // daemon's memory during a build is the decompressor's buffer, whatever the image.
        let layer_file = scratch.join("layer");
        let mut files = 0;
        let budget = std::sync::Arc::new(Budget::new(self.limits.total_bytes, stop.clone()));
        for layer in &manifest.layers {
            stop.run_until_cancelled(self.pull_layer(sources, &image.r#ref, layer, &layer_file))
                .await
                .context("the pull was stopped")??;
            let (root, path, media_type) =
                (root.clone(), layer_file.clone(), layer.media_type.clone());
            let shared = budget.clone();
            let applied = tokio::task::spawn_blocking(move || {
                apply_layer_within(&root, &media_type, std::fs::File::open(&path)?, &shared)
            })
            .await?;
            if budget.exceeded() {
                return Err(anyhow!(
                    "the image unpacks to more than {} bytes, twice the root disk",
                    budget.limit()
                ));
            }
            files += applied?;
        }
        let _ = std::fs::remove_file(&layer_file);
        let (root2, init) = (root.clone(), self.init.clone());
        tokio::task::spawn_blocking(move || prepare_root(&root2, &init)).await??;
        let dev = self
            .zfs
            .create(&image.dataset(), (self.root_gb as u64) << 30)
            .await?;
        let out = crate::host_process::command("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-L",
                "root",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
                "-d",
            ])
            .arg(&root)
            .arg(&dev)
            .output()
            .await
            .context("run mkfs.ext4")?;
        let _ = std::fs::remove_dir_all(&scratch);
        if !out.status.success() {
            return Err(anyhow!(
                "mkfs.ext4 {}: {}",
                dev.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        self.zfs.snapshot(&image.dataset(), SNAP).await?;
        tracing::info!(
            image = image.r#ref,
            files,
            dataset = image.dataset(),
            "image built"
        );
        Ok(())
    }
}

/// A source failed (the mirror is down, refused, sent too much or bytes that are not the
/// digest): it is dropped for the rest of the pull and the next one serves. The last one's
/// failure is the pull's.
fn fall_back(sources: &mut Vec<Source>, reference: &str, what: &str, why: String) -> Result<()> {
    if sources.len() == 1 {
        return Err(anyhow!("{}: {why}", sources[0].reference.registry()));
    }
    let s = sources.remove(0);
    tracing::warn!(
        image = reference,
        mirror = s.mirror.as_deref().unwrap_or(""),
        what,
        err = why,
        "mirror failed; pulling from the registry"
    );
    Ok(())
}

/// The event of a pull and build: which image, which digest, where its content came from
/// (`from`: the mirror's host, or `registry`), how long it took.
pub(super) fn pulled(
    reference: &str,
    digest: &str,
    mirror: Option<&str>,
    took: std::time::Duration,
) -> Ev {
    let secs = (took.as_secs_f64() * 10.0).round() / 10.0;
    let from = mirror.unwrap_or("registry");
    let via = mirror.map(|m| format!(" through {m}")).unwrap_or_default();
    Ev::normal(
        reason::IMAGE_PULLED,
        format!("pulled {reference} in {secs} s{via}"),
    )
    .data(serde_json::json!({"image": reference, "digest": digest, "from": from, "seconds": secs}))
}

/// A digest or a media type out of a manifest, for an error: shown only if it can be nothing
/// but a name.
fn named(s: &str) -> &str {
    let plain = |c: char| c.is_ascii_alphanumeric() || "+-./:_".contains(c);
    // The longest digest: `sha512:` and 128 digits.
    if s.len() <= 135 && s.chars().all(plain) {
        s
    } else {
        "(unreadable)"
    }
}

/// Refuses an image with no layers or a layer kind the extractor cannot read, before any
/// layer is pulled.
pub(super) fn check_layers(manifest: &OciImageManifest) -> Result<()> {
    if manifest.layers.is_empty() {
        return Err(anyhow!("image has no layers"));
    }
    if manifest.layers.len() > MAX_LAYERS {
        return Err(anyhow!(
            "image has {} layers, more than {MAX_LAYERS}",
            manifest.layers.len()
        ));
    }
    for layer in &manifest.layers {
        if !LAYER_MEDIA_TYPES.contains(&layer.media_type.as_str()) {
            return Err(anyhow!(
                "layer {}: media type {:?} is not supported",
                named(&layer.digest),
                named(&layer.media_type)
            ));
        }
    }
    Ok(())
}

pub(super) fn parse_config(data: &[u8]) -> Result<ImageConfig> {
    let v: serde_json::Value = serde_json::from_slice(data).context("image config")?;
    let c = &v["config"];
    let strings = |key: &str| -> Vec<String> {
        c[key]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut env = BTreeMap::new();
    for kv in strings("Env") {
        if let Some((k, val)) = kv.split_once('=') {
            env.insert(k.to_string(), val.to_string());
        }
    }
    let volumes = c["Volumes"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let exposed_ports = c["ExposedPorts"]
        .as_object()
        .map(|o| {
            o.keys()
                .filter_map(|k| k.split('/').next().and_then(|p| p.parse().ok()))
                .collect()
        })
        .unwrap_or_default();
    Ok(ImageConfig {
        entrypoint: strings("Entrypoint"),
        cmd: strings("Cmd"),
        env,
        workdir: c["WorkingDir"].as_str().unwrap_or("").to_string(),
        user: c["User"].as_str().unwrap_or("").to_string(),
        volumes,
        exposed_ports,
    })
}
