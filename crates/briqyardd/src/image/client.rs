//! The registry client.

use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::manifest::ImageIndexEntry;

/// How long a registry or a mirror may stay silent on a connection (each read, so a slow blob
/// is not cut). Above Zot's `syncTimeout` (10 minutes, `hack/mirror/zot.json`): a mirror's first
/// pull of an image copies it before answering. A mirror silent past it is left for the registry.
pub(super) const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The registry client's config: HTTPS except to the `plain` hosts.
pub(super) fn client_config(plain: Vec<String>) -> ClientConfig {
    ClientConfig {
        platform_resolver: Some(Box::new(host_platform)),
        protocol: if plain.is_empty() {
            ClientProtocol::Https
        } else {
            ClientProtocol::HttpsExcept(plain)
        },
        ..Default::default()
    }
}

pub(super) fn host_platform(entries: &[ImageIndexEntry]) -> Option<String> {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    };
    entries
        .iter()
        .find(|e| {
            e.platform
                .as_ref()
                .is_some_and(|p| p.os.to_string() == "linux" && p.architecture.to_string() == arch)
        })
        .map(|e| e.digest.clone())
}
