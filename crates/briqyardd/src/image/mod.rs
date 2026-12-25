//! Turns an OCI image into a root disk, once per image, and remembers its config.
//!
//! The layers are streamed one at a time to a file and applied in manifest order to a scratch
//! directory the host controls, every path resolved inside it by the kernel (`extract`: a
//! symlink in a layer never leads outside), whiteouts honoured, devices skipped;
//! `briqyard-init` is added; then `mkfs.ext4 -d` builds the disk without mounting anything.
//! The host never mounts a guest filesystem, and never holds a layer in memory.

use crate::events::Events;
use crate::store::private_dir;
use crate::zfs::Zfs;
use anyhow::{Context, Result};
use builds::Builds;
use chrono::{DateTime, Utc};
use client::{client_config, READ_TIMEOUT};
use dial::Dialer;
use limits::Limits;
use oci_client::errors::OciDistributionError;
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use url::Url;

mod builds;
mod client;
mod dial;
#[cfg(target_os = "linux")]
pub mod extract;
mod gc;
mod limits;
mod mirror;
mod pull;
#[cfg(test)]
mod tests;

pub use gc::Removal;
pub use mirror::Mirror;

/// Where briqyard-init lives inside every root disk.
pub const INIT_PATH: &str = "/.briqyard/init";

/// The snapshot machines clone.
pub const SNAP: &str = "base";

/// What the image says about how to run it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ImageConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workdir: String,
    pub user: String,
    pub volumes: Vec<String>,
    pub exposed_ports: Vec<u16>,
}

/// A built root disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image {
    pub r#ref: String,
    pub digest: String,
    /// OCI config JSON digest, distinct from the requested manifest/index digest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_digest: String,
    /// The dataset name under images/: digest plus the init's hash, shortened.
    pub key: String,
    pub config: ImageConfig,
    pub size_gb: u32,
    pub built_at: DateTime<Utc>,
}

impl Image {
    pub fn dataset(&self) -> String {
        format!("images/{}", self.key)
    }
}

pub struct Builder {
    pub zfs: Zfs,
    pub dir: PathBuf,
    pub init: PathBuf,
    pub root_gb: u32,
    /// Credentials by registry host; anything else is pulled anonymously.
    pub registries: Vec<(String, String, String)>,
    /// Pull-through mirrors, at most one per registry (ADR 0036).
    mirrors: Vec<Mirror>,
    init_hash: String,
    /// The registries spoken to over HTTP: mirrors the config says are.
    plain: Vec<String>,
    /// One registry client: its connection pool and TLS sessions serve every pull.
    client: Client,
    /// What the client's requests go through.
    dialer: Dialer,
    /// The builds under way, by key (see `take`).
    building: Builds,
    /// What a reference resolved to, and when: a tag is asked of the registry once per
    /// `resolve_ttl`, a digest never.
    resolved: Mutex<HashMap<String, (String, std::time::Instant)>>,
    pub resolve_ttl: std::time::Duration,
    /// Where a pull is logged (`image_pulled`); the manager sets it.
    pub events: Option<Events>,
    /// Pulls run at once (`PULLS_AT_ONCE`, ADR 0048): an image already built takes no turn.
    pulls: tokio::sync::Semaphore,
    /// What one pull may cost.
    limits: Limits,
    #[cfg(test)]
    pub(crate) ensure_calls: std::sync::atomic::AtomicUsize,
}

/// Pulls and builds of different images at once on a host (ADR 0048); one image's creates
/// share one build.
pub const PULLS_AT_ONCE: usize = 4;

/// The registry client, and what it dials through. `configured` are the mirrors and
/// registries of the config, dialled wherever they are; those in `plain` over HTTP.
fn connect(
    plain: &[String],
    configured: &[String],
    read_timeout: Duration,
) -> Result<(Client, Dialer)> {
    let origins = configured
        .iter()
        .map(|host| {
            let scheme = if plain.contains(host) {
                "http"
            } else {
                "https"
            };
            Url::parse(&format!("{scheme}://{host}")).with_context(|| format!("registry {host}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let dialer = Dialer::new(&origins, read_timeout)?;
    Ok((dialer.client(client_config(plain.to_vec())), dialer))
}

/// Removes the scratch a daemon that died mid-build left: no build runs before the builder
/// is made.
fn remove_scratch(dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("extract-") {
            std::fs::remove_dir_all(entry.path())
                .with_context(|| format!("remove {}", entry.path().display()))?;
        }
    }
    Ok(())
}

impl Builder {
    #[cfg(test)]
    pub(crate) fn builds_under_way(&self) -> usize {
        self.building.lock().unwrap().len()
    }

    /// Takes every pull turn, so that a build waits for one.
    #[cfg(test)]
    pub(crate) async fn hold_turns(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.pulls.acquire_many(PULLS_AT_ONCE as u32).await.unwrap()
    }

    pub fn init_sha256(&self) -> &str {
        &self.init_hash
    }

    pub fn new(
        zfs: Zfs,
        dir: PathBuf,
        init: PathBuf,
        root_gb: u32,
        mirrors: Vec<Mirror>,
    ) -> Result<Self> {
        let data =
            std::fs::read(&init).with_context(|| format!("init binary {}", init.display()))?;
        let init_hash = hex::encode(Sha256::digest(&data));
        private_dir(&dir)?;
        private_dir(&dir.join("meta"))?;
        remove_scratch(&dir)?;
        // Only a mirror may be plain HTTP: what it serves is checked by digest.
        let plain: Vec<String> = mirrors
            .iter()
            .filter(|m| m.plain_http)
            .map(|m| m.host.clone())
            .collect();
        let hosts: Vec<String> = mirrors.iter().map(|m| m.host.clone()).collect();
        let (client, dialer) = connect(&plain, &hosts, READ_TIMEOUT)?;
        Ok(Self {
            zfs,
            dir,
            init,
            root_gb,
            registries: vec![],
            mirrors,
            init_hash,
            plain,
            client,
            dialer,
            building: Mutex::new(HashMap::new()),
            resolved: Mutex::new(HashMap::new()),
            resolve_ttl: std::time::Duration::from_secs(600),
            events: None,
            pulls: tokio::sync::Semaphore::new(PULLS_AT_ONCE),
            limits: Limits::for_root(root_gb),
            #[cfg(test)]
            ensure_calls: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Credentials by registry host. Each of these hosts is also dialled wherever it is.
    pub fn set_registries(&mut self, registries: Vec<(String, String, String)>) -> Result<()> {
        let hosts: Vec<String> = self
            .mirrors
            .iter()
            .map(|m| m.host.clone())
            .chain(registries.iter().map(|(host, _, _)| host.clone()))
            .collect();
        (self.client, self.dialer) = connect(&self.plain, &hosts, READ_TIMEOUT)?;
        self.registries = registries;
        Ok(())
    }

    /// The client that may log in where `err` says it was refused: at the service the registry
    /// itself named. Registries name services on other origins (gitlab.com for
    /// registry.gitlab.com), which the client library sends no login to unless told.
    fn trusting(&self, err: &OciDistributionError) -> Option<Client> {
        let OciDistributionError::UntrustedTokenRealm { registry } = err else {
            return None;
        };
        let mut config = client_config(self.plain.clone());
        config
            .trusted_token_origins
            .insert(registry.clone(), vec![self.dialer.realm(registry)?]);
        Some(self.dialer.client(config))
    }

    fn auth_for(&self, r: &Reference) -> RegistryAuth {
        let host = r.registry();
        self.registries
            .iter()
            // One listed without a user is there to be connected to.
            .find(|(h, user, _)| h == host && !user.is_empty())
            .map(|(_, u, p)| RegistryAuth::Basic(u.clone(), p.clone()))
            .unwrap_or(RegistryAuth::Anonymous)
    }

    pub(crate) fn key(&self, digest: &str) -> String {
        let h = Sha256::digest(format!("{digest}|{}|{}", self.init_hash, self.root_gb).as_bytes());
        hex::encode(h)[..20].to_string()
    }

    fn meta_path(&self, key: &str) -> PathBuf {
        self.dir.join("meta").join(format!("{key}.json"))
    }

    fn load(&self, key: &str) -> Option<Image> {
        let data = std::fs::read(self.meta_path(key)).ok()?;
        serde_json::from_slice(&data).ok()
    }
}
